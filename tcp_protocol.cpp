#include "tcp_protocol.h"

#include <arpa/inet.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

bool write_all(int fd, const uint8_t* data, size_t len) {
    size_t written = 0;
    while (written < len) {
        const ssize_t rc = write(fd, data + written, len - written);
        if (rc <= 0) {
            return false;
        }
        written += static_cast<size_t>(rc);
    }
    return true;
}

}  // namespace

uint8_t IPHeader::version() const {
    return version_ihl >> 4;
}

uint8_t IPHeader::ihl() const {
    return version_ihl & 0x0F;
}

size_t IPHeader::header_len() const {
    return ihl() * 4;
}

size_t IPHeader::payload_len() const {
    return ntohs(total_len) - header_len();
}

bool seq_before(uint32_t lhs, uint32_t rhs) {
    return static_cast<int32_t>(lhs - rhs) < 0;
}

bool seq_after(uint32_t lhs, uint32_t rhs) {
    return seq_before(rhs, lhs);
}

void handle_ip_packet(int fd, const uint8_t* data, size_t len) {
    if (len < sizeof(IPHeader)) {
        std::fprintf(stderr, "Packet too short for IP header\n");
        return;
    }

    const auto* ip = reinterpret_cast<const IPHeader*>(data);
    if (ip->version() != 4) {
        std::fprintf(stderr, "Not an IPv4 packet; skipping\n");
        return;
    }

    const size_t header_len = ip->header_len();
    if (header_len < sizeof(IPHeader) || header_len > len) {
        std::fprintf(stderr, "Invalid header length: %zu\n", header_len);
        return;
    }

    const size_t total_len = ntohs(ip->total_len);
    if (total_len < header_len || total_len > len) {
        std::fprintf(stderr, "Invalid total length: %zu (frame len=%zu)\n", total_len, len);
        return;
    }

    const uint8_t* payload = data + header_len;
    const size_t payload_len = total_len - header_len;

    switch (ip->protocol) {
        case PROTO_ICMP:
            handle_icmp(fd, ip, payload, payload_len);
            break;
        case PROTO_TCP:
            handle_tcp(fd, ip, payload, payload_len);
            break;
        case PROTO_UDP:
            break;
        default:
            std::fprintf(stderr, "Unknown protocol: %u\n", ip->protocol);
            break;
    }
}

uint16_t compute_checksum(const void* data, size_t len) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint32_t sum = 0;

    while (len > 1) {
        sum += static_cast<uint16_t>((bytes[0] << 8) | bytes[1]);
        bytes += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += static_cast<uint16_t>(bytes[0] << 8);
    }

    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }

    return static_cast<uint16_t>(~sum);
}

void build_ip_header(uint8_t* buffer, uint16_t payload_len, uint8_t protocol, uint32_t src_ip,
                     uint32_t dst_ip) {
    auto* ip = reinterpret_cast<IPHeader*>(buffer);
    ip->version_ihl = static_cast<uint8_t>((4U << 4) | 5U);
    ip->tos = 0;
    ip->total_len = htons(static_cast<uint16_t>(sizeof(IPHeader) + payload_len));
    ip->identification = htons(0);
    ip->flags_fragment = htons(0x4000);
    ip->ttl = 64;
    ip->protocol = protocol;
    ip->checksum = 0;
    ip->src_addr = src_ip;
    ip->dst_addr = dst_ip;
    ip->checksum = htons(compute_checksum(ip, sizeof(IPHeader)));
}

void handle_icmp(int fd, const IPHeader* ip, const uint8_t* payload, size_t payload_len) {
    if (payload_len < sizeof(ICMPHeader)) {
        return;
    }

    const auto* icmp = reinterpret_cast<const ICMPHeader*>(payload);
    if (icmp->type != ICMP_ECHO_REQUEST) {
        return;
    }

    std::vector<uint8_t> reply(sizeof(IPHeader) + payload_len, 0);
    build_ip_header(reply.data(), static_cast<uint16_t>(payload_len), PROTO_ICMP, ip->dst_addr,
                    ip->src_addr);

    uint8_t* icmp_reply = reply.data() + sizeof(IPHeader);
    std::memcpy(icmp_reply, payload, payload_len);

    auto* reply_header = reinterpret_cast<ICMPHeader*>(icmp_reply);
    reply_header->type = ICMP_ECHO_REPLY;
    reply_header->code = 0;
    reply_header->checksum = 0;
    reply_header->checksum = htons(compute_checksum(icmp_reply, payload_len));

    (void)write_all(fd, reply.data(), reply.size());
}

uint16_t tcp_checksum(const IPHeader* ip, const uint8_t* tcp_data, size_t tcp_len) {
    TCPPseudoHeader pseudo{};
    pseudo.src_addr = ip->src_addr;
    pseudo.dst_addr = ip->dst_addr;
    pseudo.reserved = 0;
    pseudo.protocol = PROTO_TCP;
    pseudo.tcp_len = htons(static_cast<uint16_t>(tcp_len));

    std::vector<uint8_t> checksum_data(sizeof(TCPPseudoHeader) + tcp_len, 0);
    std::memcpy(checksum_data.data(), &pseudo, sizeof(TCPPseudoHeader));
    std::memcpy(checksum_data.data() + sizeof(TCPPseudoHeader), tcp_data, tcp_len);
    return compute_checksum(checksum_data.data(), checksum_data.size());
}

void send_tcp_packet(int fd, uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                     uint32_t seq, uint32_t ack, uint8_t flags, uint16_t window,
                     const uint8_t* data, size_t data_len) {
    std::vector<uint8_t> packet(sizeof(IPHeader) + sizeof(TCPHeader) + data_len, 0);
    build_ip_header(packet.data(), static_cast<uint16_t>(sizeof(TCPHeader) + data_len), PROTO_TCP,
                    src_ip, dst_ip);

    auto* tcp = reinterpret_cast<TCPHeader*>(packet.data() + sizeof(IPHeader));
    tcp->src_port = htons(src_port);
    tcp->dst_port = htons(dst_port);
    tcp->seq_num = htonl(seq);
    tcp->ack_num = htonl(ack);
    tcp->data_offset = static_cast<uint8_t>(5U << 4);
    tcp->flags = flags;
    tcp->window = htons(window);
    tcp->checksum = 0;
    tcp->urgent_ptr = 0;

    uint8_t* payload = packet.data() + sizeof(IPHeader) + sizeof(TCPHeader);
    if (data_len > 0 && data != nullptr) {
        std::memcpy(payload, data, data_len);
    }

    const auto* ip = reinterpret_cast<const IPHeader*>(packet.data());
    tcp->checksum = htons(
        tcp_checksum(ip, reinterpret_cast<const uint8_t*>(tcp), sizeof(TCPHeader) + data_len));
    (void)write_all(fd, packet.data(), packet.size());
}

void send_rst(int fd, const IPHeader* ip, const TCPHeader* tcp, size_t data_len) {
    const uint32_t seq = ntohl(tcp->ack_num);
    const uint32_t ack = ntohl(tcp->seq_num) + static_cast<uint32_t>(data_len) +
                         (tcp->flag_syn() ? 1U : 0U) + (tcp->flag_fin() ? 1U : 0U);
    send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port), ntohs(tcp->src_port), seq,
                    ack, TCP_RST | TCP_ACK, 0, nullptr, 0);
}

void handle_tcp(int fd, const IPHeader* ip, const uint8_t* payload, size_t payload_len) {
    if (payload_len < sizeof(TCPHeader)) {
        return;
    }

    const auto* tcp = reinterpret_cast<const TCPHeader*>(payload);
    const size_t tcp_hdr_len = tcp->header_len();
    if (tcp_hdr_len < sizeof(TCPHeader) || tcp_hdr_len > payload_len) {
        return;
    }

    ConnectionKey key{ip->src_addr, ip->dst_addr, ntohs(tcp->src_port), ntohs(tcp->dst_port)};
    const auto it = connections.find(key);

    if (tcp->flag_syn() && !tcp->flag_ack()) {
        if (it != connections.end()) {
            const TCPConnection& conn = it->second;
            send_tcp_packet(fd,
                            ip->dst_addr,
                            ip->src_addr,
                            ntohs(tcp->dst_port),
                            ntohs(tcp->src_port),
                            conn.iss,
                            conn.rcv_nxt,
                            TCP_SYN | TCP_ACK,
                            static_cast<uint16_t>(conn.rcv_wnd),
                            nullptr,
                            0);
            return;
        }
        handle_syn(fd, ip, tcp, key);
        return;
    }

    if (it != connections.end()) {
        process_tcp_state(fd, ip, tcp, payload, payload_len, it->second);
    }
}

void handle_syn(int fd, const IPHeader* ip, const TCPHeader* tcp, const ConnectionKey& key) {
    TCPConnection conn;
    conn.key = key;
    conn.state = TCPState::SYN_RECEIVED;
    conn.irs = ntohl(tcp->seq_num);
    conn.rcv_nxt = conn.irs + 1;
    conn.rcv_wnd = 65535;
    conn.iss = generate_isn();
    conn.snd_una = conn.iss;
    conn.snd_nxt = conn.iss + 1;
    conn.snd_wnd = ntohs(tcp->window);

    connections[key] = conn;

    send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port), ntohs(tcp->src_port),
                    conn.iss, conn.rcv_nxt, TCP_SYN | TCP_ACK, static_cast<uint16_t>(conn.rcv_wnd),
                    nullptr, 0);

    std::printf("[TCP] SYN received, state -> SYN_RECEIVED\n");
}

void handle_fin(int fd, const IPHeader* ip, const TCPHeader* tcp, size_t data_len,
                TCPConnection& conn) {
    conn.rcv_nxt = ntohl(tcp->seq_num) + static_cast<uint32_t>(data_len) + 1;

    send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port), ntohs(tcp->src_port),
                    conn.snd_nxt, conn.rcv_nxt, TCP_ACK, static_cast<uint16_t>(conn.rcv_wnd),
                    nullptr, 0);

    conn.state = TCPState::LAST_ACK;
    send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port), ntohs(tcp->src_port),
                    conn.snd_nxt, conn.rcv_nxt, TCP_FIN | TCP_ACK,
                    static_cast<uint16_t>(conn.rcv_wnd), nullptr, 0);
    conn.snd_nxt += 1;
}

void handle_established(int fd, const IPHeader* ip, const TCPHeader* tcp, const uint8_t* data,
                        size_t data_len, TCPConnection& conn) {
    const uint32_t seg_seq = ntohl(tcp->seq_num);
    const uint32_t seg_ack = ntohl(tcp->ack_num);

    if (tcp->flag_ack() && seq_after(seg_ack, conn.snd_una) && !seq_after(seg_ack, conn.snd_nxt)) {
        conn.snd_una = seg_ack;
        conn.snd_wnd = ntohs(tcp->window);
    }

    if (data_len > 0) {
        if (seg_seq == conn.rcv_nxt) {
            conn.rcv_nxt += static_cast<uint32_t>(data_len);

            send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port),
                            ntohs(tcp->src_port), conn.snd_nxt, conn.rcv_nxt, TCP_ACK,
                            static_cast<uint16_t>(conn.rcv_wnd), nullptr, 0);

            send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port),
                            ntohs(tcp->src_port), conn.snd_nxt, conn.rcv_nxt, TCP_ACK | TCP_PSH,
                            static_cast<uint16_t>(conn.rcv_wnd), data, data_len);
            conn.snd_nxt += static_cast<uint32_t>(data_len);
        } else if (seq_before(seg_seq, conn.rcv_nxt)) {
            send_tcp_packet(fd, ip->dst_addr, ip->src_addr, ntohs(tcp->dst_port),
                            ntohs(tcp->src_port), conn.snd_nxt, conn.rcv_nxt, TCP_ACK,
                            static_cast<uint16_t>(conn.rcv_wnd), nullptr, 0);
        }
    }

    if (tcp->flag_fin()) {
        handle_fin(fd, ip, tcp, data_len, conn);
    }
}

void process_tcp_state(int fd, const IPHeader* ip, const TCPHeader* tcp, const uint8_t* payload,
                       size_t payload_len, TCPConnection& conn) {
    const uint32_t seg_ack = ntohl(tcp->ack_num);
    const size_t tcp_hdr_len = tcp->header_len();
    if (tcp_hdr_len > payload_len) {
        return;
    }

    const size_t data_len = payload_len - tcp_hdr_len;
    const uint8_t* data = payload + tcp_hdr_len;

    switch (conn.state) {
        case TCPState::SYN_RECEIVED:
            if (tcp->flag_ack()) {
                if (seg_ack == conn.snd_nxt) {
                    conn.state = TCPState::ESTABLISHED;
                    conn.snd_una = seg_ack;
                    conn.snd_wnd = ntohs(tcp->window);
                } else {
                    ConnectionKey key_to_remove = conn.key;
                    connections.erase(key_to_remove);
                }
            }
            break;
        case TCPState::ESTABLISHED:
            handle_established(fd, ip, tcp, data, data_len, conn);
            break;
        case TCPState::LAST_ACK:
            if (tcp->flag_ack() && seg_ack == conn.snd_nxt) {
                ConnectionKey key_to_remove = conn.key;
                connections.erase(key_to_remove);
            }
            break;
        default:
            break;
    }
}
