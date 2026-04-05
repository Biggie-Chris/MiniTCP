#include "tcp_protocol.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct Pipe {
    int read_fd = -1;
    int write_fd = -1;

    Pipe() {
        int fds[2];
        const int rc = pipe(fds);
        assert(rc == 0);
        read_fd = fds[0];
        write_fd = fds[1];
        const int flags = fcntl(read_fd, F_GETFL, 0);
        assert(flags >= 0);
        assert(fcntl(read_fd, F_SETFL, flags | O_NONBLOCK) == 0);
    }

    ~Pipe() {
        if (read_fd >= 0) {
            close(read_fd);
        }
        if (write_fd >= 0) {
            close(write_fd);
        }
    }
};

std::vector<uint8_t> build_icmp_request(uint32_t src_ip, uint32_t dst_ip) {
    const std::string payload = "PING";
    std::vector<uint8_t> packet(sizeof(IPHeader) + sizeof(ICMPHeader) + payload.size(), 0);

    build_ip_header(packet.data(),
                    static_cast<uint16_t>(sizeof(ICMPHeader) + payload.size()),
                    PROTO_ICMP,
                    src_ip,
                    dst_ip);

    auto* icmp = reinterpret_cast<ICMPHeader*>(packet.data() + sizeof(IPHeader));
    icmp->type = ICMP_ECHO_REQUEST;
    icmp->code = 0;
    icmp->id = htons(0x1234);
    icmp->sequence = htons(1);
    std::memcpy(packet.data() + sizeof(IPHeader) + sizeof(ICMPHeader),
                payload.data(),
                payload.size());
    icmp->checksum = 0;
    icmp->checksum = htons(compute_checksum(icmp, sizeof(ICMPHeader) + payload.size()));
    return packet;
}

std::vector<uint8_t> build_tcp_packet(uint32_t src_ip, uint32_t dst_ip, uint16_t src_port,
                                      uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags,
                                      const std::string& payload = {}) {
    std::vector<uint8_t> packet(sizeof(IPHeader) + sizeof(TCPHeader) + payload.size(), 0);
    build_ip_header(packet.data(),
                    static_cast<uint16_t>(sizeof(TCPHeader) + payload.size()),
                    PROTO_TCP,
                    src_ip,
                    dst_ip);

    auto* tcp = reinterpret_cast<TCPHeader*>(packet.data() + sizeof(IPHeader));
    tcp->src_port = htons(src_port);
    tcp->dst_port = htons(dst_port);
    tcp->seq_num = htonl(seq);
    tcp->ack_num = htonl(ack);
    tcp->data_offset = static_cast<uint8_t>(5U << 4);
    tcp->flags = flags;
    tcp->window = htons(4096);
    tcp->checksum = 0;
    tcp->urgent_ptr = 0;
    if (!payload.empty()) {
        std::memcpy(packet.data() + sizeof(IPHeader) + sizeof(TCPHeader),
                    payload.data(),
                    payload.size());
    }
    const auto* ip = reinterpret_cast<const IPHeader*>(packet.data());
    tcp->checksum = htons(
        tcp_checksum(ip, reinterpret_cast<const uint8_t*>(tcp), sizeof(TCPHeader) + payload.size()));
    return packet;
}

void assert_ip_checksum_ok(const std::vector<uint8_t>& packet) {
    const auto* ip = reinterpret_cast<const IPHeader*>(packet.data());
    assert(compute_checksum(ip, sizeof(IPHeader)) == 0);
}

void assert_icmp_checksum_ok(const std::vector<uint8_t>& packet) {
    const auto* ip = reinterpret_cast<const IPHeader*>(packet.data());
    const size_t icmp_len = ntohs(ip->total_len) - sizeof(IPHeader);
    const auto* icmp = packet.data() + sizeof(IPHeader);
    assert(compute_checksum(icmp, icmp_len) == 0);
}

void assert_tcp_checksum_ok(const std::vector<uint8_t>& packet) {
    const auto* ip = reinterpret_cast<const IPHeader*>(packet.data());
    const size_t tcp_len = ntohs(ip->total_len) - sizeof(IPHeader);
    const auto* tcp = packet.data() + sizeof(IPHeader);
    assert(tcp_checksum(ip, tcp, tcp_len) == 0);
}

std::vector<uint8_t> drain_pipe(int fd) {
    std::vector<uint8_t> data;
    std::vector<uint8_t> chunk(4096);
    while (true) {
        const ssize_t n = read(fd, chunk.data(), chunk.size());
        if (n <= 0) {
            break;
        }
        data.insert(data.end(), chunk.begin(), chunk.begin() + n);
    }
    return data;
}

std::vector<std::vector<uint8_t>> split_packets(const std::vector<uint8_t>& bytes) {
    std::vector<std::vector<uint8_t>> packets;
    size_t offset = 0;
    while (offset + sizeof(IPHeader) <= bytes.size()) {
        const auto* ip = reinterpret_cast<const IPHeader*>(bytes.data() + offset);
        const size_t total_len = ntohs(ip->total_len);
        assert(total_len >= sizeof(IPHeader));
        assert(offset + total_len <= bytes.size());
        packets.emplace_back(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                             bytes.begin() + static_cast<std::ptrdiff_t>(offset + total_len));
        offset += total_len;
    }
    assert(offset == bytes.size());
    return packets;
}

void test_icmp_echo_reply() {
    connections.clear();
    Pipe pipe;

    const uint32_t client_ip = inet_addr("10.0.0.1");
    const uint32_t server_ip = inet_addr("10.0.0.2");
    const auto request = build_icmp_request(client_ip, server_ip);
    handle_ip_packet(pipe.write_fd, request.data(), request.size());

    const auto packets = split_packets(drain_pipe(pipe.read_fd));
    assert(packets.size() == 1);

    const auto* ip = reinterpret_cast<const IPHeader*>(packets[0].data());
    const auto* icmp =
        reinterpret_cast<const ICMPHeader*>(packets[0].data() + sizeof(IPHeader));
    assert(ip->protocol == PROTO_ICMP);
    assert(ip->src_addr == server_ip);
    assert(ip->dst_addr == client_ip);
    assert(icmp->type == ICMP_ECHO_REPLY);
    assert_ip_checksum_ok(packets[0]);
    assert_icmp_checksum_ok(packets[0]);
}

void test_tcp_handshake_echo_and_close() {
    connections.clear();
    Pipe pipe;

    const uint32_t client_ip = inet_addr("10.0.0.1");
    const uint32_t server_ip = inet_addr("10.0.0.2");
    const uint16_t client_port = 50000;
    const uint16_t server_port = 8080;
    const uint32_t client_isn = 1000;

    const auto syn = build_tcp_packet(client_ip, server_ip, client_port, server_port, client_isn, 0,
                                      TCP_SYN);
    handle_ip_packet(pipe.write_fd, syn.data(), syn.size());

    auto packets = split_packets(drain_pipe(pipe.read_fd));
    assert(packets.size() == 1);

    const auto* synack_ip = reinterpret_cast<const IPHeader*>(packets[0].data());
    const auto* synack =
        reinterpret_cast<const TCPHeader*>(packets[0].data() + sizeof(IPHeader));
    assert(synack_ip->protocol == PROTO_TCP);
    assert(synack->flag_syn());
    assert(synack->flag_ack());
    assert(ntohl(synack->ack_num) == client_isn + 1);
    assert_ip_checksum_ok(packets[0]);
    assert_tcp_checksum_ok(packets[0]);

    const uint32_t server_isn = ntohl(synack->seq_num);
    const ConnectionKey key{client_ip, server_ip, client_port, server_port};
    auto it = connections.find(key);
    assert(it != connections.end());
    assert(it->second.state == TCPState::SYN_RECEIVED);

    const auto ack =
        build_tcp_packet(client_ip, server_ip, client_port, server_port, client_isn + 1,
                         server_isn + 1, TCP_ACK);
    handle_ip_packet(pipe.write_fd, ack.data(), ack.size());
    assert(drain_pipe(pipe.read_fd).empty());

    it = connections.find(key);
    assert(it != connections.end());
    assert(it->second.state == TCPState::ESTABLISHED);

    const std::string payload = "hello";
    const auto data = build_tcp_packet(client_ip,
                                       server_ip,
                                       client_port,
                                       server_port,
                                       client_isn + 1,
                                       server_isn + 1,
                                       TCP_ACK | TCP_PSH,
                                       payload);
    handle_ip_packet(pipe.write_fd, data.data(), data.size());
    packets = split_packets(drain_pipe(pipe.read_fd));
    assert(packets.size() == 2);

    const auto* ack_only = reinterpret_cast<const TCPHeader*>(packets[0].data() + sizeof(IPHeader));
    const auto* echo = reinterpret_cast<const TCPHeader*>(packets[1].data() + sizeof(IPHeader));
    assert(ack_only->flags == TCP_ACK);
    assert((echo->flags & (TCP_ACK | TCP_PSH)) == (TCP_ACK | TCP_PSH));
    assert(ntohl(echo->ack_num) == client_isn + 1 + payload.size());
    assert(ntohl(echo->seq_num) == server_isn + 1);
    assert_ip_checksum_ok(packets[0]);
    assert_tcp_checksum_ok(packets[0]);
    assert_ip_checksum_ok(packets[1]);
    assert_tcp_checksum_ok(packets[1]);
    const std::string echoed(
        reinterpret_cast<const char*>(packets[1].data() + sizeof(IPHeader) + sizeof(TCPHeader)),
        payload.size());
    assert(echoed == payload);

    it = connections.find(key);
    assert(it != connections.end());
    assert(it->second.rcv_nxt == client_isn + 1 + payload.size());
    assert(it->second.snd_nxt == server_isn + 1 + payload.size());

    const auto fin = build_tcp_packet(client_ip,
                                      server_ip,
                                      client_port,
                                      server_port,
                                      client_isn + 1 + payload.size(),
                                      it->second.snd_nxt,
                                      TCP_FIN | TCP_ACK);
    handle_ip_packet(pipe.write_fd, fin.data(), fin.size());
    packets = split_packets(drain_pipe(pipe.read_fd));
    assert(packets.size() == 2);

    const auto* fin_ack = reinterpret_cast<const TCPHeader*>(packets[0].data() + sizeof(IPHeader));
    const auto* fin_reply =
        reinterpret_cast<const TCPHeader*>(packets[1].data() + sizeof(IPHeader));
    assert(fin_ack->flags == TCP_ACK);
    assert((fin_reply->flags & (TCP_FIN | TCP_ACK)) == (TCP_FIN | TCP_ACK));
    assert_ip_checksum_ok(packets[0]);
    assert_tcp_checksum_ok(packets[0]);
    assert_ip_checksum_ok(packets[1]);
    assert_tcp_checksum_ok(packets[1]);

    it = connections.find(key);
    assert(it != connections.end());
    assert(it->second.state == TCPState::LAST_ACK);

    const auto last_ack =
        build_tcp_packet(client_ip,
                         server_ip,
                         client_port,
                         server_port,
                         client_isn + 2 + payload.size(),
                         it->second.snd_nxt,
                         TCP_ACK);
    handle_ip_packet(pipe.write_fd, last_ack.data(), last_ack.size());
    assert(drain_pipe(pipe.read_fd).empty());
    assert(connections.find(key) == connections.end());
}

}  // namespace

int main() {
    test_icmp_echo_reply();
    test_tcp_handshake_echo_and_close();
    std::cout << "All protocol tests passed\n";
    return 0;
}
