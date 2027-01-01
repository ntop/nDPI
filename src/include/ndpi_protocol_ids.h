/*
 * ndpi_protocol_ids.h
 *
 * Copyright (C) 2011-26 - ntop.org
 *
 * nDPI is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * nDPI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with nDPI.  If not, see <http://www.gnu.org/licenses/>.
 *
 */


#ifndef __NDPI_PROTOCOL_IDS_H__
#define __NDPI_PROTOCOL_IDS_H__

#define NDPI_PROTOCOL_SIZE                  2
#define NDPI_PROTOCOL_STACK_SIZE            8

typedef enum {
  NDPI_PROTOCOL_UNKNOWN               = 0, /* Unknown or not yet classified protocol */
  NDPI_PROTOCOL_FTP_CONTROL           = 1, /* FTP Control protocol used for managing file transfers between client
                                              and server. */
  NDPI_PROTOCOL_MAIL_POP              = 2, /* POP (Post Office Protocol) is used by email clients to retrieve
                                              messages from a mail server. */
  NDPI_PROTOCOL_MAIL_SMTP             = 3, /* SMTP (Simple Mail Transfer Protocol) is the standard protocol for
                                              sending email across the Internet. */
  NDPI_PROTOCOL_MAIL_IMAP             = 4, /* IMAP (Internet Message Access Protocol) allows email clients to
                                              access and manipulate messages on a mail server. */
  NDPI_PROTOCOL_DNS                   = 5, /* DNS (Domain Name System) translates human-friendly domain names to IP
                                              addresses. */
  NDPI_PROTOCOL_IPP                   = 6, /* IPP (Internet Printing Protocol) is used for managing print jobs and
                                              queues over a network. */
  NDPI_PROTOCOL_HTTP                  = 7, /* HTTP (Hypertext Transfer Protocol) is the foundation of data
                                              communication for the World Wide Web. */
  NDPI_PROTOCOL_MDNS                  = 8, /* mDNS (Multicast DNS) resolves hostnames to IP addresses within small
                                              networks without a local DNS server. */
  NDPI_PROTOCOL_NTP                   = 9, /* NTP (Network Time Protocol) synchronizes clocks of computer systems
                                              over packet-switched datalinks. */
  NDPI_PROTOCOL_NETBIOS               = 10, /* NetBIOS (Network Basic Input/Output System) provides services
                                               related to the session layer allowing applications on separate
                                               computers to communicate. */
  NDPI_PROTOCOL_NFS                   = 11, /* NFS (Network File System) allows a user on a client computer to
                                               access files over a network much like local storage. */
  NDPI_PROTOCOL_SSDP                  = 12, /* SSDP (Simple Service Discovery Protocol) is used for advertising and
                                               discovering network services and presence information. */
  NDPI_PROTOCOL_BGP                   = 13, /* BGP (Border Gateway Protocol) manages how packets are routed across
                                               the internet through the exchange of routing information. */
  NDPI_PROTOCOL_SNMP                  = 14, /* SNMP (Simple Network Management Protocol) is used for collecting and
                                               organizing information about managed devices on IP networks. */
  NDPI_PROTOCOL_XDMCP                 = 15, /* XDMCP (X Display Manager Control Protocol) enables remote graphical
                                               logins to Unix/Linux systems. */
  NDPI_PROTOCOL_SMBV1                 = 16, /* SMB version 1 */
  NDPI_PROTOCOL_SYSLOG                = 17, /* Syslog is a standard protocol used for message logging in an IP
                                               network. */
  NDPI_PROTOCOL_DHCP                  = 18, /* DHCP (Dynamic Host Configuration Protocol) automatically assigns IP
                                               addresses to devices in a network. */
  NDPI_PROTOCOL_POSTGRES              = 19, /* PostgreSQL is an advanced open-source relational database management
                                               system. */
  NDPI_PROTOCOL_MYSQL                 = 20, /* MySQL is a popular open-source relational database management
                                               system. */
  NDPI_PROTOCOL_MS_OUTLOOK            = 21, /* Hotmail / Microsoft Outlook / Exchange */
  NDPI_PROTOCOL_VK                    = 22, /* VK (VKontakte) is a Russian online social media and social
                                               networking service. */
  NDPI_PROTOCOL_MAIL_POPS             = 23, /* POPS (POP Secure) is POP protocol used over SSL/TLS for secure email
                                               retrieval. */
  NDPI_PROTOCOL_TAILSCALE             = 24, /* Tailscale is a zero-config VPN based on WireGuard, simplifying
                                               secure network connectivity. */
  NDPI_PROTOCOL_YANDEX                = 25, /* Yandex is a Russian internet company providing multiple online
                                               services including search. */
  NDPI_PROTOCOL_NTOP                  = 26, /* ntop is a network traffic probe that shows network usage. */
  NDPI_PROTOCOL_COAP                  = 27, /* CoAP (Constrained Application Protocol) is a specialized web
                                               transfer protocol for use with constrained devices. */
  NDPI_PROTOCOL_VMWARE                = 28, /* VMware protocol used for management and data exchange in VMware
                                               virtualization platforms. */
  NDPI_PROTOCOL_MAIL_SMTPS            = 29, /* SMTPS (SMTP Secure) is SMTP protocol for sending emails over SSL/TLS
                                               encrypted connections. */
  NDPI_PROTOCOL_DTLS                  = 30, /* DTLS (Datagram Transport Layer Security) provides communications
                                               privacy for datagram protocols. */
  NDPI_PROTOCOL_UBNTAC2               = 31, /* Ubiquity UBNT AirControl = 2 */
  NDPI_PROTOCOL_BFCP                  = 32, /* BFCP (Binary Floor Control Protocol) is used for controlling and
                                               coordinating real-time data sharing and collaboration during video
                                               conferencing sessions. */
  NDPI_PROTOCOL_YANDEX_MAIL           = 33, /* Yandex.Mail is a free email service provided by the Russian internet
                                               company Yandex. */
  NDPI_PROTOCOL_YANDEX_MUSIC          = 34, /* Yandex.Music is a music streaming service offering a large library
                                               of tracks and personalized recommendations. */
  NDPI_PROTOCOL_GNUTELLA              = 35, /* Gnutella is a decentralized peer-to-peer network protocol used for
                                               file sharing. */
  NDPI_PROTOCOL_EDONKEY               = 36, /* eDonkey is a peer-to-peer file sharing network popular in the early
                                               2000s, supporting large file transfers. */
  NDPI_PROTOCOL_BITTORRENT            = 37, /* BitTorrent is a widely used peer-to-peer protocol for distributing
                                               large amounts of data efficiently. */
  NDPI_PROTOCOL_MSTEAMS_CALL          = 38, /* MS Teams (and Skype) videocalls */
  NDPI_PROTOCOL_SIGNAL                = 39, /* Signal is a secure messaging protocol known for end-to-end
                                               encryption of texts and calls. */
  NDPI_PROTOCOL_MEMCACHED             = 40, /* Memcached */
  NDPI_PROTOCOL_SMBV23                = 41, /* SMB version 2/3 */
  NDPI_PROTOCOL_MINING                = 42, /* Ethereum, ZCash, Monero */
  NDPI_PROTOCOL_NEST_LOG_SINK         = 43, /* Nest Log Sink (Nest Protect) */
  NDPI_PROTOCOL_MODBUS                = 44, /* Modbus */
  NDPI_PROTOCOL_WHATSAPP_CALL         = 45, /* WhatsApp video ad audio calls go here */
  NDPI_PROTOCOL_DATASAVER             = 46, /* Protocols used to save data on Internet communications */
  NDPI_PROTOCOL_XBOX                  = 47, /* Xbox protocol covers network traffic associated with Microsoft’s
                                               Xbox gaming consoles. */
  NDPI_PROTOCOL_QQ                    = 48, /* QQ is an instant messaging platform developed by Tencent popular in
                                               China. */
  NDPI_PROTOCOL_TIKTOK                = 49, /* TikTok is a video-sharing social networking service for short-format
                                               videos. */
  NDPI_PROTOCOL_RTSP                  = 50, /* RTSP (Real Time Streaming Protocol) controls streaming media
                                               servers. */
  NDPI_PROTOCOL_MAIL_IMAPS            = 51, /* IMAPS (IMAP over SSL) is the secure version of the Internet Message
                                               Access Protocol for email retrieval. */
  NDPI_PROTOCOL_ICECAST               = 52, /* Icecast is a streaming media project that supports audio/video
                                               streaming and broadcast. */
  NDPI_PROTOCOL_CPHA                  = 53, /* Check Point High Availability (CPHA) Protocol provides firewall
                                               redundancy and failover. */
  NDPI_PROTOCOL_IQIYI                 = 54, /* iQIYI is a Chinese online video platform with original and licensed
                                               movies, dramas, variety shows, and anime. */
  NDPI_PROTOCOL_MESHTASTIC            = 55, /* An open source, off-grid, decentralized mesh network built to run on
                                               affordable, low-power devices. */
  NDPI_PROTOCOL_YANDEX_MARKET         = 56, /* Yandex.Market is a Russian e-commerce platform for price comparison
                                               and online shopping operated by Yandex. */
  NDPI_PROTOCOL_YANDEX_DISK           = 57, /* Yandex.Disk is a cloud storage service provided by Yandex, offering
                                               file synchronization and sharing. */
  NDPI_PROTOCOL_DISCORD               = 58, /* Discord is a VoIP, instant messaging and digital distribution
                                               platform designed for creating communities. */
  NDPI_PROTOCOL_ADOBE_CONNECT         = 59, /* Adobe Connect is a web conferencing platform for online meetings,
                                               webinars, and virtual classrooms. */
  NDPI_PROTOCOL_MONGODB               = 60, /* MongoDB is a popular NoSQL database system designed for scalability
                                               and flexibility. */
  NDPI_PROTOCOL_PLURALSIGHT           = 61, /* Pluralsight is an online education platform offering tech skill
                                               development courses. */
  NDPI_PROTOCOL_YANDEX_CLOUD          = 62, /* Yandex.Cloud is a public cloud platform providing computing and
                                               storage services. */
  NDPI_PROTOCOL_OCSP                  = 63, /* OCSP (Online Certificate Status Protocol) checks the revocation
                                               status of digital certificates in real-time. */
  NDPI_PROTOCOL_VXLAN                 = 64, /* VXLAN (Virtual Extensible LAN) extends layer 2 networks over layer 3
                                               infrastructure. */
  NDPI_PROTOCOL_IRC                   = 65, /* IRC (Internet Relay Chat) is a text-based chat system for instant
                                               messaging. */
  NDPI_PROTOCOL_MERAKI_CLOUD          = 66, /* Meraki Cloud is a cloud-based network management platform by Cisco
                                               Meraki. */
  NDPI_PROTOCOL_JABBER                = 67, /* Jabber is an open instant messaging protocol based on XMPP for real-
                                               time communication. */
  NDPI_PROTOCOL_NATS                  = 68, /* NATS is a high-performance messaging system for cloud-native
                                               applications and IoT. */
  NDPI_PROTOCOL_AMONG_US              = 69, /* Among Us is a multiplayer social deduction game developed by
                                               InnerSloth. */
  NDPI_PROTOCOL_YAHOO                 = 70, /* Yahoo is a web services provider known for its email, news, and
                                               search engine products. */
  NDPI_PROTOCOL_DISNEYPLUS            = 71, /* Disney+ is a streaming service offering movies and TV series from
                                               Disney franchises. */
  NDPI_PROTOCOL_HART_IP               = 72, /* Highway Addressable Remote Transducer over IP. */
  NDPI_PROTOCOL_IP_VRRP               = 73, /* Virtual Router Redundancy Protocol (VRRP) provides automatic
                                               assignment of available IP routers to hosts. */
  NDPI_PROTOCOL_STEAM                 = 74, /* Steam is a digital distribution platform developed by Valve
                                               Corporation for games. */
  NDPI_PROTOCOL_MELSEC                = 75, /* MELSEC is a proprietary industrial protocol used by Mitsubishi
                                               Electric PLCs for communication and control. */
  NDPI_PROTOCOL_WORLDOFWARCRAFT       = 76, /* World of Warcraft (WoW) is a massively multiplayer online role-
                                               playing game (MMORPG). */
  NDPI_PROTOCOL_TELNET                = 77, /* Telnet is a network protocol for interactive text communication. */
  NDPI_PROTOCOL_STUN                  = 78, /* STUN (Session Traversal Utilities for NAT) helps devices discover
                                               public IP addresses. */
  NDPI_PROTOCOL_IPSEC                 = 79, /* IPsec authenticates and encrypts IP packets for secure communication
                                               over IP networks. */
  NDPI_PROTOCOL_IP_GRE                = 80, /* GRE (Generic Routing Encapsulation) tunnels packets to encapsulate
                                               various network protocols. */
  NDPI_PROTOCOL_IP_ICMP               = 81, /* ICMP (Internet Control Message Protocol) sends error messages and
                                               operational information. */
  NDPI_PROTOCOL_IP_IGMP               = 82, /* IGMP (Internet Group Management Protocol) manages membership of IP
                                               multicast groups. */
  NDPI_PROTOCOL_IP_EGP                = 83, /* EGP (Exterior Gateway Protocol) is an obsolete protocol for
                                               exchanging routing info. */
  NDPI_PROTOCOL_IP_SCTP               = 84, /* SCTP (Stream Control Transmission Protocol) is a reliable transport
                                               layer protocol. */
  NDPI_PROTOCOL_IP_OSPF               = 85, /* OSPF (Open Shortest Path First) is a routing protocol for IP
                                               networks. */
  NDPI_PROTOCOL_IP_IP_IN_IP           = 86, /* IP-in-IP encapsulation allows an IP packet to be wrapped inside
                                               another IP packet. */
  NDPI_PROTOCOL_RTP                   = 87, /* RTP (Real-time Transport Protocol) provides end-to-end delivery
                                               services for real-time data. */
  NDPI_PROTOCOL_RDP                   = 88, /* RDP (Remote Desktop Protocol) is Microsoft's protocol for remote
                                               graphical desktop access. */
  NDPI_PROTOCOL_VNC                   = 89, /* VNC (Virtual Network Computing) allows remote control of other
                                               computers' desktops. */
  NDPI_PROTOCOL_TUMBLR                = 90, /* Tumblr is a microblogging and social networking platform. */
  NDPI_PROTOCOL_TLS                   = 91, /* TLS (Transport Layer Security) provides encryption for network
                                               communications. */
  NDPI_PROTOCOL_SSH                   = 92, /* SSH (Secure Shell) is a protocol for secure remote login and other
                                               network services. */
  NDPI_PROTOCOL_USENET                = 93, /* Usenet is a distributed discussion system for newsgroups. */
  NDPI_PROTOCOL_MGCP                  = 94, /* MGCP (Media Gateway Control Protocol) controls media gateways on IP
                                               networks. */
  NDPI_PROTOCOL_IAX                   = 95, /* IAX (Inter-Asterisk eXchange protocol) is used for VoIP sessions,
                                               originally for Asterisk PBX. */
  NDPI_PROTOCOL_TFTP                  = 96, /* TFTP (Trivial File Transfer Protocol) is a simple file transfer
                                               protocol. */
  NDPI_PROTOCOL_AFP                   = 97, /* AFP (Apple Filing Protocol) is a network protocol for file services
                                               on macOS. */
  NDPI_PROTOCOL_YANDEX_METRIKA        = 98, /* Yandex Metrika is a web analytics service by Yandex to track website
                                               traffic. */
  NDPI_PROTOCOL_YANDEX_DIRECT         = 99, /* Yandex.Direct is an online advertising platform for contextual ads. */
  NDPI_PROTOCOL_SIP                   = 100, /* SIP (Session Initiation Protocol) is used for real-time
                                                communication session control. */
  NDPI_PROTOCOL_TRUPHONE              = 101, /* Truphone is a global mobile network provider using eSIM and VoIP. */
  NDPI_PROTOCOL_IP_ICMPV6             = 102, /* ICMPv6 is integral to IPv6 for diagnostics and error reporting. */
  NDPI_PROTOCOL_DHCPV6                = 103, /* DHCPv6 dynamically assigns IPv6 addresses and settings. */
  NDPI_PROTOCOL_ARMAGETRON            = 104, /* Armagetron Advanced is a 3D multiplayer game inspired by Tron light
                                                cycles. */
  NDPI_PROTOCOL_CROSSFIRE             = 105, /* Crossfire is an online FPS game with team combat and various modes. */
  NDPI_PROTOCOL_DOFUS                 = 106, /* Dofus is a tactical MMORPG with turn-based combat. */
  NDPI_PROTOCOL_BLACKNUT              = 107, /* Blacknut is a cloud gaming platform offering access to a catalog of
                                                games streamed over the internet. */
  NDPI_PROTOCOL_BOOSTEROID            = 108, /* Boosteroid is a cloud gaming service that enables users to play PC
                                                games on various devices via game streaming technology. */
  NDPI_PROTOCOL_GUILDWARS2            = 109, /* Guild Wars is an online RPG known for dynamic events and PvP. */
  NDPI_PROTOCOL_AMAZON_ALEXA          = 110, /* Amazon Alexa voice service protocol for smart devices. */
  NDPI_PROTOCOL_KERBEROS              = 111, /* Kerberos is a protocol for secure network authentication. */
  NDPI_PROTOCOL_LDAP                  = 112, /* LDAP is a protocol for accessing directory services. */
  NDPI_PROTOCOL_NEXON                 = 113, /* Nexon is a South Korean video game developer and publisher. */
  NDPI_PROTOCOL_MSSQL_TDS             = 114, /* TDS (Tabular Data Stream) is the protocol used by Microsoft SQL
                                                Server for client-server communication. */
  NDPI_PROTOCOL_PPTP                  = 115, /* PPTP (Point-to-Point Tunneling Protocol) is a VPN protocol that
                                                creates secure tunnels for remote access. */
  NDPI_PROTOCOL_IP_AH                 = 116, /* IPsec Authentication Header (AH): packet integrity, data origin
                                                authentication and replay protection (no encryption). */
  NDPI_PROTOCOL_IP_ESP                = 117, /* IPsec Encapsulating Security Payload (ESP): confidentiality,
                                                integrity and authentication of IP packets. */
  NDPI_PROTOCOL_SLACK                 = 118, /* Slack is a business communication platform offering chat, file
                                                sharing, and integrations. */
  NDPI_PROTOCOL_FACEBOOK              = 119, /* Facebook (Meta) is a social networking service and platform. */
  NDPI_PROTOCOL_TWITTER               = 120, /* Twitter (now X) is a microblogging and social networking service. */
  NDPI_PROTOCOL_DROPBOX               = 121, /* Dropbox is a cloud storage and file synchronization service. */
  NDPI_PROTOCOL_GMAIL                 = 122, /* Gmail is Google's email service. */
  NDPI_PROTOCOL_GOOGLE_MAPS           = 123, /* Google Maps is a web mapping platform offering satellite imagery,
                                                street maps, real-time traffic, and route planning. */
  NDPI_PROTOCOL_YOUTUBE               = 124, /* YouTube is a video sharing and streaming platform owned by Google. */
  NDPI_PROTOCOL_MOZILLA               = 125, /* Mozilla-related traffic, especially Firefox browser. */
  NDPI_PROTOCOL_GOOGLE                = 126, /* Google's internet services and products traffic. */
  NDPI_PROTOCOL_MS_RPCH               = 127, /* RPC over HTTP(s): tunnels Microsoft RPC traffic over HTTP/HTTPS
                                                (used by Exchange/Outlook Anywhere). */
  NDPI_PROTOCOL_NETFLOW               = 128, /* NetFlow is a network protocol developed by Cisco for collecting IP
                                                traffic information and monitoring network traffic flow. */
  NDPI_PROTOCOL_SFLOW                 = 129, /* sFlow is a packet sampling technology for monitoring traffic in
                                                data networks in real time. */
  NDPI_PROTOCOL_HTTP_CONNECT          = 130, /* HTTP CONNECT method is used to establish a tunnel to the server,
                                                typically for SSL traffic through proxies. */
  NDPI_PROTOCOL_HTTP_PROXY            = 131, /* HTTP PROXY traffic represents connections through HTTP proxy
                                                servers, used for web content caching, filtering, and
                                                anonymization. */
  NDPI_PROTOCOL_CITRIX                = 132, /* It also includes the old NDPI_PROTOCOL_CITRIX_ONLINE */
  NDPI_PROTOCOL_NETFLIX               = 133, /* Netflix is a leading streaming entertainment service delivering
                                                movies, TV shows, and original content. */
  NDPI_PROTOCOL_LASTFM                = 134, /* Last.fm is a music recommendation and streaming service that
                                                provides personalized music charts and discovery. */
  NDPI_PROTOCOL_WAZE                  = 135, /* Waze is a GPS navigation app providing real-time traffic and road
                                                info. */
  NDPI_PROTOCOL_YOUTUBE_UPLOAD        = 136, /* Upload files to youtube */
  NDPI_PROTOCOL_HULU                  = 137, /* Hulu is a streaming platform offering live and on-demand TV and
                                                movies. */
  NDPI_PROTOCOL_CHECKMK               = 138, /* Checkmk is an IT monitoring system for servers, apps, networks, and
                                                cloud. */
  NDPI_PROTOCOL_AJP                   = 139, /* Apache JServ Protocol (AJP) proxies web server requests to
                                                application servers. */
  NDPI_PROTOCOL_APPLE                 = 140, /* Apple protocol includes various services related to Apple devices
                                                and ecosystem. */
  NDPI_PROTOCOL_WEBEX                 = 141, /* Webex is a video conferencing and online meeting application by
                                                Cisco. */
  NDPI_PROTOCOL_WHATSAPP              = 142, /* WhatsApp is a messaging app by Meta, offering encrypted messaging
                                                and calls. */
  NDPI_PROTOCOL_APPLE_ICLOUD          = 143, /* iCloud is Apple’s cloud storage and computing service. */
  NDPI_PROTOCOL_VIBER                 = 144, /* Viber is a cross-platform messaging and VoIP app. */
  NDPI_PROTOCOL_APPLE_ITUNES          = 145, /* Apple iTunes is a media player and content store. */
  NDPI_PROTOCOL_RADIUS                = 146, /* RADIUS protocol provides centralized Authentication, Authorization,
                                                and Accounting. */
  NDPI_PROTOCOL_WINDOWS_UPDATE        = 147, /* Windows Update service traffic used by Microsoft Windows to deliver
                                                OS updates, security patches, and driver updates. */
  NDPI_PROTOCOL_TEAMVIEWER            = 148, /* TeamViewer is remote access software for desktop sharing and file
                                                transfer. */
  NDPI_PROTOCOL_EGD                   = 149, /* Ethernet Global Data (EGD) protocol for real-time data exchange in
                                                industrial automation. */
  NDPI_PROTOCOL_HCL_NOTES             = 150, /* HCL Notes (formerly Lotus Notes) is a collaborative client-server
                                                application. */
  NDPI_PROTOCOL_SAP                   = 151, /* Session Announcement Protocol (SAP) announces multicast session
                                                info. */
  NDPI_PROTOCOL_GTP                   = 152, /* GPRS Tunneling Protocol (GTP) carries mobile data within GSM and
                                                UMTS. */
  NDPI_PROTOCOL_WSD                   = 153, /* Web Services Dynamic Discovery (WS-Discovery) locates services on
                                                local networks. */
  NDPI_PROTOCOL_LLMNR                 = 154, /* Link-Local Multicast Name Resolution (LLMNR) resolves names on
                                                local links. */
  NDPI_PROTOCOL_TOCA_BOCA             = 155, /* Toca Boca produces creative mobile games for children. */
  NDPI_PROTOCOL_SPOTIFY               = 156, /* Spotify is a music streaming service offering millions of tracks
                                                and podcasts. */
  NDPI_PROTOCOL_FACEBOOK_MESSENGER    = 157, /* Facebook Messenger is an instant messaging service by Meta. */
  NDPI_PROTOCOL_H323                  = 158, /* H.323 is a standard for real-time voice, video, and data
                                                communications. */
  NDPI_PROTOCOL_OPENVPN               = 159, /* OpenVPN is an open-source VPN protocol for secure connections. */
  NDPI_PROTOCOL_NOE                   = 160, /* NOE is a VoIP protocol for Alcatel-Lucent compatible telephone
                                                systems. */
  NDPI_PROTOCOL_CISCOVPN              = 161, /* Cisco VPN protocols secure virtual private network connections. */
  NDPI_PROTOCOL_TEAMSPEAK             = 162, /* TeamSpeak is a voice-over-IP app for gamer communication. */
  NDPI_PROTOCOL_TOR                   = 163, /* Tor enables anonymous communication via onion routing. */
  NDPI_PROTOCOL_SKINNY                = 164, /* Skinny Client Control Protocol (SCCP) is a Cisco VoIP signaling
                                                protocol. */
  NDPI_PROTOCOL_RTCP                  = 165, /* RTCP (Real-time Transport Control Protocol) works alongside RTP. */
  NDPI_PROTOCOL_RSYNC                 = 166, /* Rsync is a fast incremental file transfer utility. */
  NDPI_PROTOCOL_ORACLE                = 167, /* Oracle database communication protocol. */
  NDPI_PROTOCOL_CORBA                 = 168, /* CORBA enables software components to communicate over a network. */
  NDPI_PROTOCOL_CANONICAL             = 169, /* Canonical Ltd., developer of Ubuntu Linux and related services. */
  NDPI_PROTOCOL_WHOIS_DAS             = 170, /* WHOIS DAS queries databases storing Internet resource assignments. */
  NDPI_PROTOCOL_SD_RTN                = 171, /* Agora SD-RTN: https://www.agora.io/en */
  NDPI_PROTOCOL_SOCKS                 = 172, /* SOCKS routes network packets through proxy servers. */
  NDPI_PROTOCOL_NINTENDO              = 173, /* Nintendo network communication protocols for consoles and services. */
  NDPI_PROTOCOL_RTMP                  = 174, /* RTMP (Real-Time Messaging Protocol) streams audio, video, and data. */
  NDPI_PROTOCOL_FTP_DATA              = 175, /* FTP Data Protocol transfers data separately from control
                                                connections. */
  NDPI_PROTOCOL_WIKIPEDIA             = 176, /* Wikipedia is a free, collaborative, multilingual online
                                                encyclopedia. */
  NDPI_PROTOCOL_ZMQ                   = 177, /* ZeroMQ (ZMQ) is a high-performance asynchronous messaging library. */
  NDPI_PROTOCOL_AMAZON                = 178, /* Amazon generic network traffic including retail, AWS, and content
                                                delivery. */
  NDPI_PROTOCOL_EBAY                  = 179, /* eBay is an online marketplace for quality goods and services. */
  NDPI_PROTOCOL_CNN                   = 180, /* CNN is an American news television channel providing 24-hour news
                                                coverage. */
  NDPI_PROTOCOL_MEGACO                = 181, /* Megaco (H.248) protocol for controlling media gateways in VoIP. */
  NDPI_PROTOCOL_REDIS                 = 182, /* RESP (REdis Serialization Protocol) is the wire protocol used by
                                                Redis clients to communicate with Redis servers. */
  NDPI_PROTOCOL_PINTEREST             = 183, /* Pinterest is a social media platform for sharing images and ideas. */
  NDPI_PROTOCOL_OSPF                  = 184, /* OSPF (Open Shortest Path First) is a routing protocol for IP
                                                networks. */
  NDPI_PROTOCOL_TELEGRAM              = 185, /* Telegram is a cloud-based instant messaging app focusing on speed
                                                and security. */
  NDPI_PROTOCOL_COD_MOBILE            = 186, /* Call of Duty: Mobile is a popular shooter game for iOS and Android. */
  NDPI_PROTOCOL_PANDORA               = 187, /* Pandora is an Internet radio and streaming music service. */
  NDPI_PROTOCOL_QUIC                  = 188, /* QUIC is a transport layer protocol by Google improving web app
                                                performance. */
  NDPI_PROTOCOL_ZOOM                  = 189, /* Zoom video conference. */
  NDPI_PROTOCOL_EAQ                   = 190, /* EAQ is a Brazilian organization measuring broadband quality. */
  NDPI_PROTOCOL_OOKLA                 = 191, /* Ookla operates Speedtest.net for network performance testing. */
  NDPI_PROTOCOL_AMQP                  = 192, /* AMQP is an open standard application layer protocol for messaging
                                                middleware. */
  NDPI_PROTOCOL_KAKAOTALK             = 193, /* KakaoTalk Chat (no voice call) */
  NDPI_PROTOCOL_KAKAOTALK_VOICE       = 194, /* KakaoTalk Voice */
  NDPI_PROTOCOL_TWITCH                = 195, /* Twitch is a live streaming platform for gaming and esports. */
  NDPI_PROTOCOL_DOH_DOT               = 196, /* DoH (DNS over HTTPS), DoT (DNS over TLS), DoQ (DNS over QUIC). TODO: rename in NDPI_PROTOCOL_DOH_DOT_DOQ? */
  NDPI_PROTOCOL_WECHAT                = 197, /* WeChat is a Chinese messaging, social media, and payment app. */
  NDPI_PROTOCOL_MPEGTS                = 198, /* MPEG Transport Stream (TS) is a standard for transmission/storage
                                                of audio, video, data. */
  NDPI_PROTOCOL_SNAPCHAT              = 199, /* Snapchat is a multimedia messaging app known for ephemeral
                                                messages. */
  NDPI_PROTOCOL_SINA                  = 200, /* Sina is a Chinese company operating web services including Sina
                                                Weibo. */
  NDPI_PROTOCOL_GOOGLE_MEET           = 201, /* Google Meet is Google’s video conferencing service. */
  NDPI_PROTOCOL_IFLIX                 = 202, /* iflix is a video on demand service for emerging markets. */
  NDPI_PROTOCOL_GITHUB                = 203, /* GitHub is a platform for version control and collaborative
                                                development. */
  NDPI_PROTOCOL_BJNP                  = 204, /* BJNP is a proprietary USB-over-IP network printing discovery
                                                protocol by Canon. */
  NDPI_PROTOCOL_REDDIT                = 205, /* Reddit is a social news and discussion website. */
  NDPI_PROTOCOL_WIREGUARD             = 206, /* WireGuard is a modern VPN protocol noted for simplicity and speed. */
  NDPI_PROTOCOL_SMPP                  = 207, /* SMPP is a protocol for exchanging SMS messages. */
  NDPI_PROTOCOL_DNSCRYPT              = 208, /* DNSCrypt authenticates and encrypts DNS traffic. */
  NDPI_PROTOCOL_TINC                  = 209, /* Tinc is an open-source VPN daemon creating secure private networks. */
  NDPI_PROTOCOL_DEEZER                = 210, /* Deezer is a music streaming service. */
  NDPI_PROTOCOL_INSTAGRAM             = 211, /* Instagram is a social app for photo and video sharing. */
  NDPI_PROTOCOL_MICROSOFT             = 212, /* Microsoft protocol includes various proprietary communications. */
  NDPI_PROTOCOL_BLIZZARD              = 213, /* Blizzard Entertainment is a game developer known for WoW, Diablo,
                                                StarCraft. */
  NDPI_PROTOCOL_TEREDO                = 214, /* Teredo is an IPv6 transition technology that provides IPv6
                                                connectivity through IPv4 NAT. */
  NDPI_PROTOCOL_HOTSPOT_SHIELD        = 215, /* Hotspot Shield is a VPN service providing encrypted internet
                                                connections and privacy protection. */
  NDPI_PROTOCOL_IMO                   = 216, /* imo is a free video calling and instant messaging application. */
  NDPI_PROTOCOL_GOOGLE_DRIVE          = 217, /* Google Drive is a cloud storage and file synchronization service. */
  NDPI_PROTOCOL_OCS                   = 218, /* OCS (Office Communications Server) is Microsoft's enterprise
                                                instant messaging and conferencing platform, predecessor to Lync
                                                and Skype for Business. */
  NDPI_PROTOCOL_MICROSOFT_365         = 219, /* Microsoft 365 (formerly Office 365) is a cloud-based subscription
                                                service combining Office apps, cloud storage, and collaboration
                                                tools. */
  NDPI_PROTOCOL_CLOUDFLARE            = 220, /* Cloudflare is a web infrastructure and security company providing
                                                CDN, DDoS protection, DNS services, and security solutions. */
  NDPI_PROTOCOL_MS_ONE_DRIVE          = 221, /* Microsoft OneDrive is a cloud storage service integrated with
                                                Microsoft 365, providing file hosting, synchronization, and
                                                sharing. */
  NDPI_PROTOCOL_MQTT                  = 222, /* MQTT (Message Queuing Telemetry Transport) is a lightweight
                                                publish-subscribe messaging protocol widely used in IoT
                                                applications for device communication. */
  NDPI_PROTOCOL_RX                    = 223, /* RX (Remote Execution) is a remote procedure call protocol developed
                                                by Carnegie Mellon University, used by AFS (Andrew File System). */
  NDPI_PROTOCOL_APPLESTORE            = 224, /* Apple App Store traffic includes app downloads, updates, in-app
                                                purchases, and related Apple services communication. */
  NDPI_PROTOCOL_OPENDNS               = 225, /* OpenDNS (now part of Cisco Umbrella) provides DNS resolution
                                                services with security filtering, phishing protection, and content
                                                filtering. */
  NDPI_PROTOCOL_GIT                   = 226, /* Git protocol traffic for distributed version control operations
                                                including clone, fetch, push, and pull operations. */
  NDPI_PROTOCOL_DRDA                  = 227, /* DRDA (Distributed Relational Database Architecture) is a protocol
                                                for distributed database communication, primarily used by IBM DB2
                                                and other database systems. */
  NDPI_PROTOCOL_PLAYSTORE             = 228, /* Google Play Store traffic for Android app downloads, updates, in-
                                                app purchases, and Google Play services communication. */
  NDPI_PROTOCOL_SOMEIP                = 229, /* SOME/IP (Scalable service-Oriented MiddlewarE over IP) is an
                                                automotive middleware solution for service-oriented communication
                                                in vehicles (ECU-to-ECU). */
  NDPI_PROTOCOL_FIX                   = 230, /* FIX (Financial Information eXchange) protocol is an industry-
                                                standard messaging protocol for real-time electronic securities
                                                trading and market data. */
  NDPI_PROTOCOL_PLAYSTATION           = 231, /* PlayStation Network (PSN) traffic for Sony's gaming platform,
                                                including game downloads, multiplayer gaming, streaming, and store
                                                access. */
  NDPI_PROTOCOL_PASTEBIN              = 232, /* Pastebin is a web application for storing and sharing text content. */
  NDPI_PROTOCOL_LINKEDIN              = 233, /* LinkedIn is a professional networking platform owned by Microsoft,
                                                used for career development, job searching, and business
                                                networking. */
  NDPI_PROTOCOL_SOUNDCLOUD            = 234, /* SoundCloud is an audio streaming and distribution platform popular
                                                with musicians for sharing and discovering music. */
  NDPI_PROTOCOL_VALVE_SDR             = 235, /* Used by all modern Valve games */
  NDPI_PROTOCOL_LISP                  = 236, /* LISP separates IP addresses into Endpoint IDs and Routing Locators. */
  NDPI_PROTOCOL_DIAMETER              = 237, /* Diameter is an AAA network protocol, successor to RADIUS. */
  NDPI_PROTOCOL_APPLE_PUSH            = 238, /* Apple Push Notification Service (APNs) delivers notifications to
                                                Apple devices. */
  NDPI_PROTOCOL_GOOGLE_SERVICES       = 239, /* Google Services cover various APIs and endpoints used by Google. */
  NDPI_PROTOCOL_AMAZON_VIDEO          = 240, /* Amazon Video is Amazon's video streaming service. */
  NDPI_PROTOCOL_GOOGLE_DOCS           = 241, /* Google Docs allows collaborative online document editing. */
  NDPI_PROTOCOL_WHATSAPP_FILES        = 242, /* Videos, pictures, voice messages... */
  NDPI_PROTOCOL_TARGUS_GETDATA        = 243, /* Targus GetData is a proprietary protocol for Targus device data
                                                transfer. */
  NDPI_PROTOCOL_DNP3                  = 244, /* DNP3 is a communication protocol for process automation systems. */
  NDPI_PROTOCOL_IEC60870              = 245, /* https://en.wikipedia.org/wiki/IEC_60870-5 */
  NDPI_PROTOCOL_BLOOMBERG             = 246, /* Bloomberg services traffic identified by domains and ASN
                                                registrations. */
  NDPI_PROTOCOL_CAPWAP                = 247, /* CAPWAP protocol manages wireless access points centrally. */
  NDPI_PROTOCOL_ZABBIX                = 248, /* Zabbix protocol supports agent-server communication for monitoring. */
  NDPI_PROTOCOL_S7COMM                = 249, /* S7comm: Siemens proprietary protocol for PLC communication in
                                                industrial automation (SIMATIC S7). */
  NDPI_PROTOCOL_MSTEAMS               = 250, /* Microsoft Teams collaboration app protocol. */
  NDPI_PROTOCOL_WEBSOCKET             = 251, /* WebSocket provides full-duplex communication channels over TCP. */
  NDPI_PROTOCOL_ANYDESK               = 252, /* AnyDesk is a platform-independent remote desktop app. */
  NDPI_PROTOCOL_SOAP                  = 253, /* SOAP is a protocol for exchanging structured info in web services
                                                using XML. */
  NDPI_PROTOCOL_APPLE_SIRI            = 254, /* Apple Siri is a voice assistant integrated into Apple devices. */
  NDPI_PROTOCOL_SNAPCHAT_CALL         = 255, /* Snapchat Call provides voice and video communication between users. */
  NDPI_PROTOCOL_HPVIRTGRP             = 256, /* HP Virtual Group is HP's proprietary virtualization protocol. */
  NDPI_PROTOCOL_GENSHIN_IMPACT        = 257, /* Genshin Impact is an action RPG game with live data exchanges. */
  NDPI_PROTOCOL_ACTIVISION            = 258, /* Activision network traffic, including Call of Duty games. */
  NDPI_PROTOCOL_FORTICLIENT           = 259, /* FortiClient security suite with VPN and endpoint protection. */
  NDPI_PROTOCOL_Z3950                 = 260, /* Z39.50 protocol for searching and retrieving info from remote
                                                databases, often library systems. */
  NDPI_PROTOCOL_LIKEE                 = 261, /* Likee is a short-video creation and sharing platform. */
  NDPI_PROTOCOL_GITLAB                = 262, /* GitLab is a DevOps platform with Git repository management and
                                                CI/CD. */
  NDPI_PROTOCOL_AVAST_SECUREDNS       = 263, /* Avast Secure DNS provides safer browsing by blocking unsafe
                                                websites. */
  NDPI_PROTOCOL_CASSANDRA             = 264, /* Apache Cassandra is a distributed NoSQL database system for big
                                                data. */
  NDPI_PROTOCOL_AMAZON_AWS            = 265, /* Generic traffic from Amazon Web Services (AWS) cloud computing
                                                platform. */
  NDPI_PROTOCOL_SALESFORCE            = 266, /* Salesforce is a cloud-based CRM platform. */
  NDPI_PROTOCOL_VIMEO                 = 267, /* Vimeo is a video hosting and sharing platform. */
  NDPI_PROTOCOL_FACEBOOK_VOIP         = 268, /* Facebook’s voice over IP communications within Messenger. */
  NDPI_PROTOCOL_SIGNAL_VOIP           = 269, /* Signal’s encrypted voice calling feature. */
  NDPI_PROTOCOL_FUZE                  = 270, /* Fuze is a unified communications platform. */
  NDPI_PROTOCOL_GTP_U                 = 271, /* GTP-U carries user data within mobile networks. */
  NDPI_PROTOCOL_GTP_C                 = 272, /* GTP-C controls tunnel establishment in mobile networks. */
  NDPI_PROTOCOL_GTP_PRIME             = 273, /* GTP Prime is a signaling protocol used in LTE for billing and
                                                charging. */
  NDPI_PROTOCOL_ALIBABA               = 274, /* Alibaba is a major Chinese conglomerate specializing in e-commerce
                                                and technology. */
  NDPI_PROTOCOL_CRASHLYSTICS          = 275, /* Crashlytics is a crash reporting tool by Google Firebase. */
  NDPI_PROTOCOL_MICROSOFT_AZURE       = 276, /* Microsoft Azure cloud computing platform. */
  NDPI_PROTOCOL_ICLOUD_PRIVATE_RELAY  = 277, /* iCloud Private Relay increases privacy by routing traffic through
                                                multiple relays. */
  NDPI_PROTOCOL_ETHERNET_IP           = 278, /* Ethernet/IP adapts the Common Industrial Protocol to Ethernet. */
  NDPI_PROTOCOL_BADOO                 = 279, /* Badoo is a social networking and dating service. */
  NDPI_PROTOCOL_ACCUWEATHER           = 280, /* AccuWeather provides real-time weather forecasts and alerts. */
  NDPI_PROTOCOL_GOOGLE_CLASSROOM      = 281, /* Google Classroom simplifies school assignment management. */
  NDPI_PROTOCOL_HSRP                  = 282, /* HSRP provides IP network failover and redundancy. */
  NDPI_PROTOCOL_CYBERSECURITY         = 283, /* Cybersecurity companies */
  NDPI_PROTOCOL_GOOGLE_CLOUD          = 284, /* Google Cloud provides cloud computing services. */
  NDPI_PROTOCOL_TENCENT               = 285, /* Tencent network services and applications. */
  NDPI_PROTOCOL_RAKNET                = 286, /* RakNet is a C++ game networking engine. */
  NDPI_PROTOCOL_XIAOMI                = 287, /* Xiaomi communication protocols for devices and IoT. */
  NDPI_PROTOCOL_EDGECAST              = 288, /* EdgeCast (now part of Edgio/Verizon Media) is a CDN (Content
                                                Delivery Network) providing global content acceleration and
                                                delivery services. */
  NDPI_PROTOCOL_CACHEFLY              = 289, /* CacheFly is a content delivery network focused on video streaming. */
  NDPI_PROTOCOL_SOFTETHER             = 290, /* SoftEther VPN supports multiple protocols including SSL-VPN and
                                                L2TP. */
  NDPI_PROTOCOL_MPEGDASH              = 291, /* MPEG-DASH enables adaptive bitrate streaming over the Internet. */
  NDPI_PROTOCOL_DAZN                  = 292, /* DAZN is a sports subscription video streaming service. */
  NDPI_PROTOCOL_GOTO                  = 293, /* GoTo products, mainly GoToMeeting */
  NDPI_PROTOCOL_RSH                   = 294, /* Remote Shell (rsh) executes shell commands remotely. */
  NDPI_PROTOCOL_1KXUN                 = 295, /* 1Kxun is a Chinese internet company offering web services. */
  NDPI_PROTOCOL_IP_PGM                = 296, /* PGM is a reliable multicast transport protocol. */
  NDPI_PROTOCOL_IP_PIM                = 297, /* PIM is a multicast routing protocol family for IP packets. */
  NDPI_PROTOCOL_COLLECTD              = 298, /* Collectd gathers system and application metrics periodically. */
  NDPI_PROTOCOL_TUNNELBEAR            = 299, /* TunnelBear is a consumer VPN service. */
  NDPI_PROTOCOL_CLOUDFLARE_WARP       = 300, /* Cloudflare Warp offers secure VPN and DNS resolution. */
  NDPI_PROTOCOL_I3D                   = 301, /* i3d.net: Game Hosting service */
  NDPI_PROTOCOL_RIOTGAMES             = 302, /* Riot Games develops games like League of Legends and Valorant. */
  NDPI_PROTOCOL_PSIPHON               = 303, /* Psiphon circumvents internet censorship using VPN and proxy tech. */
  NDPI_PROTOCOL_ULTRASURF             = 304, /* UltraSurf bypasses firewalls and protects privacy via proxy. */
  NDPI_PROTOCOL_THREEMA               = 305, /* Threema is a privacy-focused instant messaging app. */
  NDPI_PROTOCOL_ALICLOUD              = 306, /* Alibaba Cloud offers cloud computing services. */
  NDPI_PROTOCOL_AVAST                 = 307, /* Avast provides antivirus and internet security software. */
  NDPI_PROTOCOL_TIVOCONNECT           = 308, /* TiVo Connect enables streaming to TiVo set-top boxes. */
  NDPI_PROTOCOL_KISMET                = 309, /* Kismet detects and monitors wireless networks. */
  NDPI_PROTOCOL_FASTCGI               = 310, /* FastCGI interfaces programs with web servers to boost dynamic web
                                                app performance. */
  NDPI_PROTOCOL_FTPS                  = 311, /* FTPS extends FTP with TLS/SSL for security. */
  NDPI_PROTOCOL_NATPMP                = 312, /* NAT-PMP auto-configures port forwarding on NAT gateways. */
  NDPI_PROTOCOL_SYNCTHING             = 313, /* Syncthing synchronizes files continuously between devices. */
  NDPI_PROTOCOL_CRYNET                = 314, /* CryNetwork is CryEngine 5’s proprietary multiplayer protocol. */
  NDPI_PROTOCOL_LINE                  = 315, /* LINE is a messaging app with voice/video calls and social features. */
  NDPI_PROTOCOL_LINE_CALL             = 316, /* LINE Call offers free voice calls within LINE app. */
  NDPI_PROTOCOL_APPLETVPLUS           = 317, /* Apple TV+ streams original shows and movies. */
  NDPI_PROTOCOL_DIRECTV               = 318, /* DirecTV offers satellite TV and interactive services. */
  NDPI_PROTOCOL_HBO                   = 319, /* HBO provides premium TV series, movies, and docs. */
  NDPI_PROTOCOL_VUDU                  = 320, /* Vudu offers digital movies and TV rentals/purchases. */
  NDPI_PROTOCOL_SHOWTIME              = 321, /* Showtime offers original series, movies, and sports programming. */
  NDPI_PROTOCOL_DAILYMOTION           = 322, /* Dailymotion is a video-sharing platform. */
  NDPI_PROTOCOL_LIVESTREAM            = 323, /* Livestream enables live event broadcasting. */
  NDPI_PROTOCOL_TENCENTVIDEO          = 324, /* Tencent Video streams movies, TV, and variety shows. */
  NDPI_PROTOCOL_IHEARTRADIO           = 325, /* iHeartRadio streams music and radio stations. */
  NDPI_PROTOCOL_TIDAL                 = 326, /* Tidal offers high-fidelity music streaming. */
  NDPI_PROTOCOL_TUNEIN                = 327, /* TuneIn streams live news, radio, and podcasts. */
  NDPI_PROTOCOL_SIRIUSXMRADIO         = 328, /* SiriusXM offers satellite and online radio services. */
  NDPI_PROTOCOL_MUNIN                 = 329, /* Munin visualizes network and system resource metrics. */
  NDPI_PROTOCOL_ELASTICSEARCH         = 330, /* Elasticsearch is a distributed search and analytics engine. */
  NDPI_PROTOCOL_TUYA_LP               = 331, /* TUYA LAN Protocol; IoT OS: https://github.com/tuya/tuya-iotos-embeded-sdk-wifi-ble-bk7231n */
  NDPI_PROTOCOL_TPLINK_SHP            = 332, /* TP-LINK Smart Home Protocol */
  NDPI_PROTOCOL_SOURCE_ENGINE         = 333, /* Source Engine protocol (A2S) is Valve's UDP-based game server query
                                                protocol. */
  NDPI_PROTOCOL_BACNET                = 334, /* BACnet provides building automation and control communications. */
  NDPI_PROTOCOL_OICQ                  = 335, /* OICQ is an early name for Tencent’s QQ instant messaging protocol. */
  NDPI_PROTOCOL_HOTS                  = 336, /* Heroes of the Storm */
  NDPI_PROTOCOL_FACEBOOK_REEL_STORY   = 337, /* Facebook Reel Story relates to story clip streaming on Facebook. */
  NDPI_PROTOCOL_SRTP                  = 338, /* SRTP provides encryption and authentication for RTP streams. */
  NDPI_PROTOCOL_OPERA_VPN             = 339, /* Opera VPN is a free VPN bundled with Opera Browser. */
  NDPI_PROTOCOL_EPICGAMES             = 340, /* Epic Games develops Unreal Engine and games like Fortnite. */
  NDPI_PROTOCOL_GEFORCENOW            = 341, /* GeForce Now is Nvidia’s cloud gaming service. */
  NDPI_PROTOCOL_NVIDIA                = 342, /* Generic traffic from Nvidia sites. */
  NDPI_PROTOCOL_BITCOIN               = 343, /* Bitcoin is a prominent cryptocurrency. */
  NDPI_PROTOCOL_PROTONVPN             = 344, /* Proton VPN is a VPN service by Proton AG. */
  NDPI_PROTOCOL_APACHE_THRIFT         = 345, /* Apache Thrift: RPC framework and interface definition language for
                                                scalable cross-language services. */
  NDPI_PROTOCOL_ROBLOX                = 346, /* Roblox is an online game platform and creation system. */
  NDPI_PROTOCOL_SERVICE_LOCATION      = 347, /* Service Location Protocol enables device service discovery on local
                                                networks. */
  NDPI_PROTOCOL_MULLVAD               = 348, /* Mullvad VPN service operated by Mullvad VPN AB, Sweden. */
  NDPI_PROTOCOL_HTTP2                 = 349, /* HTTP/2 is a major revision of the HTTP protocol. */
  NDPI_PROTOCOL_HAPROXY               = 350, /* HAProxy is a high availability load balancer and reverse proxy. */
  NDPI_PROTOCOL_RMCP                  = 351, /* Intelligent Platform Management Interface (IPMI) RMCP protocol. */
  NDPI_PROTOCOL_CAN                   = 352, /* Controller Area Network (CAN) for automotive applications. */
  NDPI_PROTOCOL_PROTOBUF              = 353, /* Protocol Buffers is a structured data serialization format. */
  NDPI_PROTOCOL_ETHEREUM              = 354, /* Ethereum is a decentralized blockchain with smart contract support. */
  NDPI_PROTOCOL_TELEGRAM_VOIP         = 355, /* Telegram audio/video call protocol. */
  NDPI_PROTOCOL_SINA_WEIBO            = 356, /* Chinese microblogging site Sina Weibo. */
  NDPI_PROTOCOL_TESLA_SERVICES        = 357, /* Tesla services traffic including vehicle telemetry, over-the-air
                                                software updates, navigation data, and mobile app communication. */
  NDPI_PROTOCOL_PTPV2                 = 358, /* IEEE 1588-2008 Precision Time Protocol Version 2. */
  NDPI_PROTOCOL_RTPS                  = 359, /* Real-Time Publish Subscribe Protocol. */
  NDPI_PROTOCOL_OPC_UA                = 360, /* IEC62541 OPC Unified Architecture protocol. */
  NDPI_PROTOCOL_S7COMM_PLUS           = 361, /* Siemens proprietary protocol for PLC data exchange (different from
                                                classic S7Comm). */
  NDPI_PROTOCOL_FINS                  = 362, /* Factory Interface Network Service (FINS) protocol used by Omron
                                                PLCs. */
  NDPI_PROTOCOL_ETHERSIO              = 363, /* Ether-S-I/O protocol used by Saia-Burgess PLCs. */
  NDPI_PROTOCOL_UMAS                  = 364, /* UMAS is Schneider Electric's proprietary protocol based on Modbus. */
  NDPI_PROTOCOL_BECKHOFF_ADS          = 365, /* Automation Device Specification protocol for Beckhoff PLCs. */
  NDPI_PROTOCOL_ISO9506_1_MMS         = 366, /* Manufacturing Message Specification (MMS) protocol for device
                                                remote control. */
  NDPI_PROTOCOL_IEEE_C37118           = 367, /* IEEE standard for Synchrophasor Data Transfer. */
  NDPI_PROTOCOL_ETHERSBUS             = 368, /* Ether-S-Bus protocol for Saia-Burgess PLC communication. */
  NDPI_PROTOCOL_MONERO                = 369, /* Monero is a privacy-focused cryptocurrency. */
  NDPI_PROTOCOL_DCERPC                = 370, /* DCE/RPC is a remote procedure call mechanism specification. */
  NDPI_PROTOCOL_PROFINET_IO           = 371, /* PROFINET/IO is a field bus protocol based on connectionless
                                                DCE/RPC. */
  NDPI_PROTOCOL_HISLIP                = 372, /* HiSLIP is for remote control of LAN-based test and measurement
                                                instruments. */
  NDPI_PROTOCOL_UFTP                  = 373, /* Encrypted UDP based FTP with multicast. */
  NDPI_PROTOCOL_OPENFLOW              = 374, /* OpenFlow is a network protocol associated with Software-Defined
                                                Networking. */
  NDPI_PROTOCOL_JSON_RPC              = 375, /* JSON-RPC is a remote procedure call protocol encoded in JSON. */
  NDPI_PROTOCOL_WEBDAV                = 376, /* WebDAV extends HTTP to collaboratively edit and manage files on Web
                                                servers. */
  NDPI_PROTOCOL_APACHE_KAFKA          = 377, /* Apache Kafka is a distributed event streaming platform. */
  NDPI_PROTOCOL_NOMACHINE             = 378, /* NoMachine is a proprietary remote desktop software. */
  NDPI_PROTOCOL_IEC62056              = 379, /* IEC 62056-4-7 DLMS/COSEM transport layer for IP. */
  NDPI_PROTOCOL_HL7                   = 380, /* Hospital Protocol */
  NDPI_PROTOCOL_CEPH                  = 381, /* Ceph is a scalable distributed storage system. */
  NDPI_PROTOCOL_GOOGLE_CHAT           = 382, /* Google Chat is Google’s instant messaging service, successor to
                                                Hangouts. */
  NDPI_PROTOCOL_ROUGHTIME             = 383, /* Protocol for rough time sync with cryptographic server
                                                verification. */
  NDPI_PROTOCOL_PIA                   = 384, /* Private Internet Access (PIA) VPN service. */
  NDPI_PROTOCOL_KCP                   = 385, /* KCP is a fast, reliable protocol supporting TCP-like streams with
                                                low latency. */
  NDPI_PROTOCOL_DOTA2                 = 386, /* Dota 2 is a popular multiplayer MOBA game by Valve. */
  NDPI_PROTOCOL_MUMBLE                = 387, /* Mumble is a free, low-latency, high-quality voice chat app. */
  NDPI_PROTOCOL_YOJIMBO               = 388, /* Yojimbo is a secure client/server UDP-based protocol. */
  NDPI_PROTOCOL_ELECTRONICARTS        = 389, /* Electronic Arts is a major game publisher and producer. */
  NDPI_PROTOCOL_STOMP                 = 390, /* STOMP is an interoperable protocol for asynchronous message
                                                passing. */
  NDPI_PROTOCOL_RADMIN                = 391, /* Radmin is remote access software for Windows. */
  NDPI_PROTOCOL_RAFT                  = 392, /* Raft is a consensus protocol for distributed logs. */
  NDPI_PROTOCOL_CIP                   = 393, /* CIP (Common Industrial Protocol) is an industrial protocol used in
                                                automation and control systems, particularly in Ethernet/IP and
                                                DeviceNet networks. */
  NDPI_PROTOCOL_GEARMAN               = 394, /* Gearman is a network job-queuing system. */
  NDPI_PROTOCOL_TENCENTGAMES          = 395, /* Protocol used by Tencent's various games (mostly mobile). */
  NDPI_PROTOCOL_GAIJIN                = 396, /* Gaijin Entertainment games protocols. */
  NDPI_PROTOCOL_C1222                 = 397, /* ANSI C12.22 protocol for communication with electric meters. */
  NDPI_PROTOCOL_HUAWEI                = 398, /* Generic traffic related to Huawei. */
  NDPI_PROTOCOL_HUAWEI_CLOUD          = 399, /* Huawei Mobile Cloud services. */
  NDPI_PROTOCOL_DLEP                  = 400, /* Dynamic Link Exchange Protocol (DLEP) supports radio-aware routing. */
  NDPI_PROTOCOL_BFD                   = 401, /* Bidirectional Forwarding Detection detects faults between routers
                                                or switches. */
  NDPI_PROTOCOL_NETEASE_GAMES         = 402, /* Traffic from NetEase games. */
  NDPI_PROTOCOL_PATHOFEXILE           = 403, /* Path of Exile is a free online action RPG. */
  NDPI_PROTOCOL_GOOGLE_CALL           = 404, /* Voip/audio/video calls from Google Chat/Meet/... */
  NDPI_PROTOCOL_PFCP                  = 405, /* PFCP protocol communicates between control and user planes in
                                                4G/5G. */
  NDPI_PROTOCOL_FLUTE                 = 406, /* File Delivery over Unidirectional Transport protocol. */
  NDPI_PROTOCOL_LOLWILDRIFT           = 407, /* League of Legends: Wild Rift mobile MOBA game. */
  NDPI_PROTOCOL_TESO                  = 408, /* The Elder Scrolls Online MMORPG. */
  NDPI_PROTOCOL_LDP                   = 409, /* Label Distribution Protocol establishes label paths in MPLS. */
  NDPI_PROTOCOL_KNXNET_IP             = 410, /* KNXnet/IP extends KNX home/building automation over IP. */
  NDPI_PROTOCOL_BLUESKY               = 411, /* Bluesky decentralized microblogging platform. */
  NDPI_PROTOCOL_MASTODON              = 412, /* Mastodon is open-source software for self-hosted social networking. */
  NDPI_PROTOCOL_THREADS               = 413, /* Threads is a social media service by Meta. */
  NDPI_PROTOCOL_VIBER_VOIP            = 414, /* Viber audio/video call protocol. */
  NDPI_PROTOCOL_ZUG                   = 415, /* ZUG protocol is part of Casper 2.0 blockchain consensus. */
  NDPI_PROTOCOL_JRMI                  = 416, /* Java Remote Method Invocation protocol. */
  NDPI_PROTOCOL_RIPE_ATLAS            = 417, /* RIPE Atlas probe protocol for Internet measurement. */
  NDPI_PROTOCOL_HLS                   = 418, /* HTTP Live Streaming (HLS) segments media for adaptive streaming. */
  NDPI_PROTOCOL_CLICKHOUSE            = 419, /* ClickHouse is a columnar database for OLAP. */
  NDPI_PROTOCOL_NANO                  = 420, /* Nano is a fast, fee-less, eco-friendly cryptocurrency. */
  NDPI_PROTOCOL_OPENWIRE              = 421, /* OpenWire is Apache ActiveMQ’s wire protocol. */
  NDPI_PROTOCOL_CNP_IP                = 422, /* Encapsulation of LonWorks control network over IP. */
  NDPI_PROTOCOL_ATG                   = 423, /* Automatic Tank Gauge system data transfer protocol. */
  NDPI_PROTOCOL_TRDP                  = 424, /* Train Real Time Data Protocol standardized by IEC. */
  NDPI_PROTOCOL_LUSTRE                = 425, /* Lustre is a parallel distributed file system for supercomputing. */
  NDPI_PROTOCOL_NORDVPN               = 426, /* NordVPN is a VPN service. */
  NDPI_PROTOCOL_SURFSHARK             = 427, /* Surfshark VPN service. */
  NDPI_PROTOCOL_CACTUSVPN             = 428, /* CactusVPN service. */
  NDPI_PROTOCOL_WINDSCRIBE            = 429, /* Windscribe VPN service. */
  NDPI_PROTOCOL_SONOS                 = 430, /* Sonos provides high-quality wireless sound systems. */
  NDPI_PROTOCOL_DINGTALK              = 431, /* DingTalk is a collaboration platform by Alibaba. */
  NDPI_PROTOCOL_PALTALK               = 432, /* Paltalk is a video chat and messaging app. */
  NDPI_PROTOCOL_NAVER                 = 433, /* Naver is South Korea's top search engine and platform. */
  NDPI_PROTOCOL_SHEIN                 = 434, /* Shein is a fast fashion retailer. */
  NDPI_PROTOCOL_TEMU                  = 435, /* Temu is an online marketplace by PDD Holdings. */
  NDPI_PROTOCOL_TAOBAO                = 436, /* Taobao is a Chinese online shopping platform. */
  NDPI_PROTOCOL_MIKROTIK              = 437, /* MikroTik Neighbor Discovery Protocol (MNDP) finds compatible
                                                neighbor routers/switches. */
  NDPI_PROTOCOL_DICOM                 = 438, /* Hospital Protocol */
  NDPI_PROTOCOL_PARAMOUNTPLUS         = 439, /* Paramount+ is a subscription video streaming service. */
  NDPI_PROTOCOL_YANDEX_ALICE          = 440, /* Yandex Alice voice assistant, similar to Alexa. */
  NDPI_PROTOCOL_VIVOX                 = 441, /* Vivox provides real-time voice and text chat for games. */
  NDPI_PROTOCOL_DIGITALOCEAN          = 442, /* DigitalOcean cloud service provider. */
  NDPI_PROTOCOL_RUTUBE                = 443, /* RUTUBE is a Russian video streaming platform. */
  NDPI_PROTOCOL_LAGOFAST              = 444, /* LagoFast Game Booster improves gaming performance by reducing lag. */
  NDPI_PROTOCOL_GEARUP_BOOSTER        = 445, /* GearUp Booster reduces game lag. */
  NDPI_PROTOCOL_RUMBLE                = 446, /* Rumble is a video sharing and streaming platform known for hosting
                                                live streams and video content. */
  NDPI_PROTOCOL_UBIQUITY              = 447, /* Traffic from Ubiquity sites and services. */
  NDPI_PROTOCOL_MSDO                  = 448, /* Microsoft Delivery Optimization distributes Windows updates and
                                                content. */
  NDPI_PROTOCOL_ROCKSTAR_GAMES        = 449, /* Traffic related to Rockstar Games services and launcher. */
  NDPI_PROTOCOL_KICK                  = 450, /* Kick.com live streaming platform. */
  NDPI_PROTOCOL_HAMACHI               = 451, /* LogMeIn Hamachi VPN service (primarily used for gaming and remote
                                                access). */
  NDPI_PROTOCOL_GLBP                  = 452, /* Gateway Load Balancing Protocol (GLBP) - Cisco proprietary protocol
                                                that provides first-hop redundancy and load balancing for IPv4 and
                                                IPv6 networks. */
  NDPI_PROTOCOL_EASYWEATHER           = 453, /* The EasyWeather protocol is a proprietary UDP based protocol used
                                                by some weather stations to announce and export weather data over a
                                                network. */
  NDPI_PROTOCOL_MUDFISH               = 454, /* Mudfish is a VPN dedicated for games to reduce lag and improve
                                                connection quality. */
  NDPI_PROTOCOL_TRISTATION            = 455, /* Proprietary, industrial grade, Safety Instrumented Systems (SIS)
                                                protocol for safety-shutdown technologies. */
  NDPI_PROTOCOL_SAMSUNG_SDP           = 456, /* Proprietary service discovery protocol used by Samsung devices i.e. */
  NDPI_PROTOCOL_MATTER                = 457, /* Matter is an open-source, royalty-free connectivity standard for
                                                smart home devices. */
  NDPI_PROTOCOL_AWS_COGNITO           = 458, /* Amazon Cognito is an identity platform for web and mobile apps. */
  NDPI_PROTOCOL_AWS_API_GATEWAY       = 459, /* Amazon API Gateway is a fully managed service that makes it easy
                                                for developers to create, publish, maintain, monitor, and secure
                                                APIs at any scale. */
  NDPI_PROTOCOL_AWS_KINESIS           = 460, /* Amazon Kinesis is a family of services provided by Amazon Web
                                                Services (AWS) for processing and analyzing real-time streaming
                                                data at a large scale. */
  NDPI_PROTOCOL_AWS_EC2               = 461, /* Amazon Elastic Compute Cloud (EC2): virtual servers (instances) in
                                                the Amazon Web Services cloud. */
  NDPI_PROTOCOL_AWS_EMR               = 462, /* Amazon EMR (Elastic MapReduce): managed cluster platform for big
                                                data frameworks such as Hadoop and Spark. */
  NDPI_PROTOCOL_AWS_S3                = 463, /* Amazon Simple Storage Service (Amazon S3) is an object storage
                                                service that offers industry-leading scalability, data
                                                availability, security, and performance. */
  NDPI_PROTOCOL_AWS_CLOUDFRONT        = 464, /* Amazon CloudFront is a CDN that speeds up distribution of static
                                                and dynamic web content to users. */
  NDPI_PROTOCOL_AWS_DYNAMODB          = 465, /* Amazon DynamoDB is a fully managed NoSQL key-value and document
                                                database service from AWS. */
  NDPI_PROTOCOL_ESPN                  = 466, /* Visit ESPN to get up-to-the-minute sports news coverage, scores,
                                                highlights and commentary for NHL, NFL, MLB, NBA, College Football,
                                                NCAA Basketball and more. */
  NDPI_PROTOCOL_AKAMAI                = 467, /* Akamai Technologies, Inc. */
  NDPI_PROTOCOL_JSON                  = 468, /* JSON (JavaScript Object Notation) is an open standard file format
                                                and data interchange format that uses human-readable text. */
  NDPI_PROTOCOL_MSGPACK               = 469, /* MessagePack is an extremely efficient object serialization library. */
  NDPI_PROTOCOL_GITHUB_COPILOT        = 470, /* GitHub Copilot is a code completion and programming AI-assistant
                                                developed by GitHub. */
  NDPI_PROTOCOL_GITHUB_PACKAGES       = 471, /* GitHub Packages is a platform for hosting and managing packages,
                                                including containers and other dependencies. */
  NDPI_PROTOCOL_GITHUB_ACTIONS        = 472, /* GitHub Actions is a continuous integration and continuous delivery
                                                (CI/CD) platform that allows you to automate your build, test, and
                                                deployment pipeline. */
  NDPI_PROTOCOL_YOUTUBE_KIDS          = 473, /* YouTube Kids is a video platform by Google designed for children,
                                                offering curated, age-appropriate content with parental controls. */
  NDPI_PROTOCOL_SBE                   = 474, /* A FIX standard for binary message encoding. */
  NDPI_PROTOCOL_IRIS                  = 475, /* InterSystems IRIS: multi-model database and data platform for real-
                                                time mission-critical applications. */
  NDPI_PROTOCOL_LIBP2P                = 476, /* libp2p is a modular network stack and open-source library that
                                                enables developers to build decentralised, peer-to-peer (P2P)
                                                applications. */
  NDPI_PROTOCOL_NETMOTION             = 477, /* NetMotion Mobility: enterprise mobile VPN that keeps sessions
                                                persistent across network changes. */
  NDPI_PROTOCOL_PROTON                = 478, /* Proton account/umbrella traffic (proton.me): sign-in and any Proton
                                                AG service not matched by a more specific Proton protocol below. */
  NDPI_PROTOCOL_PROTON_MAIL           = 479, /* Proton Mail is an end-to-end encrypted email service by Proton AG. */
  NDPI_PROTOCOL_PROTON_PASS           = 480, /* Proton Pass is an end-to-end encrypted password manager by Proton
                                                AG. */
  NDPI_PROTOCOL_PROTON_DRIVE          = 481, /* Proton Drive is an end-to-end encrypted cloud storage service by
                                                Proton AG. */
  NDPI_PROTOCOL_PROTON_CALENDAR       = 482, /* Proton Calendar is an end-to-end encrypted calendar service by
                                                Proton AG. */
  NDPI_PROTOCOL_PROTON_DOCS           = 483, /* Proton Docs is an end-to-end encrypted collaborative document and
                                                spreadsheet editor by Proton AG. */
  NDPI_PROTOCOL_PROTON_WALLET         = 484, /* Proton Wallet is a self-custodial Bitcoin wallet by Proton AG. */
  NDPI_PROTOCOL_PROTON_LUMO           = 485, /* Proton Lumo is a privacy-focused AI assistant by Proton AG. */
  NDPI_PROTOCOL_PROTON_MEET           = 486, /* Proton Meet is an end-to-end encrypted video conferencing service
                                                by Proton AG. */
  NDPI_PROTOCOL_YGGDRASIL             = 487, /* Yggdrasil is a new experimental compact routing scheme. */
  NDPI_PROTOCOL_NEBULA                = 488, /* Nebula is a self-hosted overlay networking tool designed to be
                                                fast, secure, and scalable. */
  NDPI_PROTOCOL_DISCORD_CALL          = 489, /* Discoed Call protocol handles both audio and video calls within the
                                                Discord app. */
  NDPI_PROTOCOL_FREEFIRE              = 490, /* Free Fire is a popular battle royale game for iOS and Android
                                                developed by Garena. */
  NDPI_PROTOCOL_KIK                   = 491, /* Kik Messenger is an instant messaging application for mobile
                                                devices. */
  NDPI_PROTOCOL_CHARACTER_AI          = 492, /* CharacterAI is an AI chatbot platform. */
  NDPI_PROTOCOL_DUCKDUCKGO            = 493, /* DuckDuckGo is a privacy-oriented search engine. */
  NDPI_PROTOCOL_PEACOCK               = 494, /* Peacock is NBCUniversal's video streaming service. */
  NDPI_PROTOCOL_SUPERCELL             = 495, /* Supercell is a mobile game company (Brawl Stars, Clash of Clans,
                                                and others). */
  NDPI_PROTOCOL_POWERSHELL            = 496, /* PowerShell is a task-based command-line shell and scripting
                                                language developed by Microsoft for task automation and
                                                configuration management. */
  NDPI_PROTOCOL_JANITORAI             = 497, /* JanitorAI is an AI roleplay platform, often featuring adult
                                                content. */
  NDPI_PROTOCOL_L2TP                  = 498, /* Layer 2 Tunneling Protocol (L2TP) is a tunneling protocol used to
                                                support virtual private networks (VPNs) or as part of the delivery
                                                of services by ISPs. */
  NDPI_PROTOCOL_ANTHROPIC             = 499, /* Anthropic is an AI safety and research company. */
  NDPI_PROTOCOL_SAMSUNG_MAGICINFO     = 500, /* Samsung MagicInfo is a digital signage content and device
                                                management solution. */

  /* If you add a new protocol, please update the documentation at doc/protocols.rst, too! */

  /*
    IMPORTANT
    before allocating a new identifier please fill up
    one of those named NDPI_PROTOCOL_FREE_XXX and not used
    (placeholders to avoid protocol renumbering).
    Ids 800-900 are reserved: see NDPI_ENTERPRISE_PROTOCOL_ID_FIRST
  */

  /* IMPORTANT: DO NOT ADD A "_LAST" or "_MAX" ENTRY HERE!!!
     The number of protocols is calculated at runtime!
   */
} ndpi_protocol_id_t;

/*
  Ids reserved for the protocols available only in the enterprise version: do NOT
  use them for public protocols! After 799, the next public id is 901
*/
#define NDPI_ENTERPRISE_PROTOCOL_ID_FIRST	1025
#define NDPI_ENTERPRISE_PROTOCOL_ID_LAST	2048

#endif /* __NDPI_PROTOCOL_IDS_H__ */
