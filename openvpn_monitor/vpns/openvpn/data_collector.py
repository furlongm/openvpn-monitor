#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright 2011 VPAC <http://www.vpac.org>
# Copyright 2012-2024 Marcus Furlong <furlongm@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, version 3 only.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>

import logging
import re
import semver
import string
from collections import deque
from ipaddress import ip_address
from geoip2.errors import AddressNotFoundError
from pprint import pformat
from util import get_date
from vpns.openvpn.management_connection import ManagementConnection


class VPNDataCollector(object):

    def __init__(self, vpns, gi, **kwargs):
        self.vpns = vpns
        for _, vpn in list(self.vpns.items()):
            self.collect_data(vpn, gi)

    def collect_data(self, vpn, gi):
        connection = ManagementConnection(vpn)
        connection.connect()
        if connection.is_connected():
            full_version = connection.send_command('version')
            release = self.parse_version(full_version)
            if not release:
                logging.error(f'Failed to parse version for VPN: {vpn.get("name")}')
                vpn['management_connection_successful'] = False
                vpn['error'] = 'Failed to parse version'
                connection.disconnect()
                return
            version = semver.Version.parse(release.split(' ')[1])
            vpn['release'] = release
            vpn['version'] = version
            state = connection.send_command('state')
            vpn['state'] = self.parse_state(state)
            stats = connection.send_command('load-stats')
            vpn['stats'] = self.parse_stats(stats)
            status = connection.send_command('status 3')
            vpn['sessions'] = self.parse_status(status, version, gi)
        connection.disconnect()

    @staticmethod
    def parse_state(data):
        state = {}
        for line in data.splitlines():
            parts = line.split(',')
            logging.debug(f'=== begin split line\n{parts}\n=== end split line')
            if parts[0].startswith('>INFO') or \
               parts[0].startswith('END') or \
               parts[0].startswith('>CLIENT'):
                continue
            else:
                state['up_since'] = get_date(date_string=parts[0], uts=True)
                state['connected'] = parts[1]
                state['success'] = parts[2]
                try:
                    if parts[3]:
                        state['local_ip'] = ip_address(parts[3])
                    else:
                        state['local_ip'] = ''
                    if parts[4]:
                        state['remote_ip'] = ip_address(parts[4])
                        state['mode'] = 'Client'
                    else:
                        state['remote_ip'] = ''
                        state['mode'] = 'Server'
                    if len(parts) > 8 and parts[8]:
                        state['local_ipv6'] = ip_address(parts[8])
                except (ValueError, IndexError) as e:
                    logging.warning(f'Error parsing state IP addresses: {e}')
                    state['local_ip'] = ''
                    state['remote_ip'] = ''
                    state['mode'] = 'Server'
        return state

    @staticmethod
    def parse_stats(data):
        stats = {}
        line = re.sub('SUCCESS: ', '', data)
        parts = line.split(',')
        logging.debug(f'=== begin split line\n{parts}\n=== end split line')
        stats['nclients'] = int(re.sub('nclients=', '', parts[0]))
        stats['bytesin'] = int(re.sub('bytesin=', '', parts[1]))
        stats['bytesout'] = int(re.sub('bytesout=', '', parts[2]).replace('\r\n', ''))
        return stats

    def parse_status(self, data, version, gi):
        client_section = False
        routes_section = False
        sessions = {}
        client_session = {}

        for line in data.splitlines():
            parts = deque(line.split('\t'))
            logging.debug(f'=== begin split line\n{parts}\n=== end split line')

            if parts[0].startswith('END'):
                break
            if parts[0].startswith('TITLE') or \
               parts[0].startswith('GLOBAL') or \
               parts[0].startswith('TIME'):
                continue
            if parts[0] == 'HEADER':
                if parts[1] == 'CLIENT_LIST':
                    client_section = True
                    routes_section = False
                if parts[1] == 'ROUTING_TABLE':
                    client_section = False
                    routes_section = True
                continue

            if parts[0].startswith('TUN') or \
               parts[0].startswith('TCP') or \
               parts[0].startswith('Auth'):
                parts = parts[0].split(',')
            if parts[0] == 'TUN/TAP read bytes':
                client_session['tuntap_read'] = int(parts[1])
                continue
            if parts[0] == 'TUN/TAP write bytes':
                client_session['tuntap_write'] = int(parts[1])
                continue
            if parts[0] == 'TCP/UDP read bytes':
                client_session['tcpudp_read'] = int(parts[1])
                continue
            if parts[0] == 'TCP/UDP write bytes':
                client_session['tcpudp_write'] = int(parts[1])
                continue
            if parts[0] == 'Auth read bytes':
                client_session['auth_read'] = int(parts[1])
                sessions['Client'] = client_session
                continue

            if client_section:
                session = {}
                parts.popleft()
                common_name = parts.popleft()
                remote_str = parts.popleft()
                remote, port, protocol = self.parse_remote_address(remote_str)
                remote_ip = ip_address(remote)
                session['remote_ip'] = remote_ip
                if port:
                    session['port'] = int(port)
                else:
                    session['port'] = ''
                if protocol:
                    session['protocol'] = protocol
                if session['remote_ip'].is_private:
                    session['location'] = 'RFC1918'
                elif session['remote_ip'].is_loopback:
                    session['location'] = 'loopback'
                else:
                    try:
                        if gi:
                            gir = gi.city(str(session.get('remote_ip')))
                            session['location'] = gir.country.iso_code
                            session['region'] = gir.subdivisions.most_specific.iso_code
                            session['city'] = gir.city.name
                            session['country'] = gir.country.name
                            session['longitude'] = gir.location.longitude
                            session['latitude'] = gir.location.latitude
                    except AddressNotFoundError as e:
                        logging.warning(e)
                    except SystemError as e:
                        logging.warning(f'SystemError during GeoIP lookup: {e}')
                local_ipv4 = parts.popleft()
                if local_ipv4:
                    session['local_ip'] = ip_address(local_ipv4)
                else:
                    session['local_ip'] = ''
                if version >= semver.Version.parse('2.4.0'):
                    local_ipv6 = parts.popleft()
                    if local_ipv6:
                        session['local_ipv6'] = ip_address(local_ipv6)
                session['bytes_recv'] = int(parts.popleft())
                session['bytes_sent'] = int(parts.popleft())
                parts.popleft()
                session['connected_since'] = get_date(parts.popleft(), uts=True)
                username = parts.popleft()
                if username != 'UNDEF':
                    session['username'] = username
                else:
                    session['username'] = common_name
                if common_name and common_name != username:
                    session['hostname'] = common_name
                if version >= semver.Version.parse('2.4.0'):
                    session['client_id'] = parts.popleft()
                    session['peer_id'] = parts.popleft()
                sessions[str(session['local_ip'])] = session

            if routes_section:
                local_ip = parts[1]
                route_remote, route_port, _ = self.parse_remote_address(parts[3])
                route_address = self.get_remote_address(route_remote, route_port)
                last_seen = get_date(parts[5], uts=True)
                # Match by IPv4 key, or find session whose local_ipv6 matches
                matched_key = None
                if sessions.get(local_ip):
                    matched_key = local_ip
                else:
                    for s_key, s_val in sessions.items():
                        if str(s_val.get('local_ipv6', '')) == local_ip:
                            matched_key = s_key
                            break
                if matched_key:
                    if sessions[matched_key].get('last_seen'):
                        if sessions[matched_key]['last_seen'] < last_seen:
                            sessions[matched_key]['last_seen'] = last_seen
                    else:
                        sessions[matched_key]['last_seen'] = last_seen
                elif self.is_mac_address(local_ip):
                    matching_local_ips = [sessions[s]['local_ip']
                                          for s in sessions if route_address ==
                                          self.get_remote_address(sessions[s]['remote_ip'], sessions[s]['port'])]
                    if len(matching_local_ips) == 1:
                        local_ip = f'{matching_local_ips[0]}'
                        if sessions[local_ip].get('last_seen'):
                            prev_last_seen = sessions[local_ip].get('last_seen')
                            if prev_last_seen < last_seen:
                                sessions[local_ip]['last_seen'] = last_seen
                        else:
                            sessions[local_ip]['last_seen'] = last_seen

        if sessions:
            pretty_sessions = pformat(sessions)
            logging.debug(f'=== begin sessions\n{pretty_sessions}\n=== end sessions')
        else:
            logging.debug('no sessions found')

        return sessions

    @staticmethod
    def parse_version(data):
        for line in data.splitlines():
            if line.startswith('OpenVPN'):
                return line.replace('OpenVPN Version: ', '')
        return None

    @staticmethod
    def parse_remote_address(remote_str):
        """Parse remote address, stripping protocol prefix added in OpenVPN 2.7+.

        Handles formats:
          - 1.2.3.4:5678            (IPv4 with port, pre-2.7)
          - 1.2.3.4(5678)           (IPv4 with port, alternative)
          - ::ffff:1.2.3.4          (IPv6, no port)
          - udp4:1.2.3.4:5678       (IPv4 with protocol prefix, 2.7+)
          - tcp4-server:1.2.3.4:5678 (IPv4 with protocol prefix, 2.7+, TCP server)
          - udp6:::ffff:1.2.3.4     (IPv6 with protocol prefix, 2.7+)
          - udp6:[2001:db8::1]:5678 (IPv6 with protocol prefix and port, 2.7+)

        Returns (address, port, protocol) tuple.
        """
        protocol = None
        for prefix in ('udp4:', 'udp6:', 'tcp4:', 'tcp6:', 'tcp4-server:', 'tcp6-server:'):
            if remote_str.startswith(prefix):
                protocol = prefix[:4]
                remote_str = remote_str[len(prefix):]
                break
        if remote_str.startswith('['):
            remote, port = remote_str[1:].split(']:')
        elif remote_str.count(':') == 1:
            remote, port = remote_str.split(':')
        elif '(' in remote_str:
            remote, port = remote_str.split('(')
            port = port[:-1]
        else:
            remote = remote_str
            port = None
        return remote, port, protocol

    @staticmethod
    def is_mac_address(s):
        return len(s) == 17 and \
            len(s.split(':')) == 6 and \
            all(c in string.hexdigits for c in s.replace(':', ''))

    @staticmethod
    def get_remote_address(ip, port):
        if port:
            return f'{ip}:{port}'
        else:
            return f'{ip}'
