#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

#include "tcp_protocol.h"

namespace {

std::string ipv4_to_string(uint32_t addr) {
    char ip_str[INET_ADDRSTRLEN] = {};
    const in_addr in{addr};
    if (inet_ntop(AF_INET, &in, ip_str, sizeof(ip_str)) == nullptr) {
        return "<invalid-ip>";
    }
    return ip_str;
}

}  // namespace

int tun_alloc(const std::string& dev_name) {
    // 打开TUN驱动的克隆设备
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        throw std::runtime_error("无法打开 /dev/net/tun，需要root权限");
    }

    struct ifreq ifr{};
    // IFF_TUN: 创建TUN设备（不是TAP）
    // IFF_NO_PI: 不要额外的协议信息头（4字节），直接给裸IP包
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

    // 指定设备名，比如 "tun0"
    strncpy(ifr.ifr_name, dev_name.c_str(), IFNAMSIZ - 1);

    // 通过ioctl创建设备
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        close(fd);
        throw std::runtime_error("ioctl TUNSETIFF 失败");
    }

    return fd;
}

int main() {
    char tun_name[IFNAMSIZ] = "tun0";

    // 1. 分配 TUN 设备 (调用你之前的 tun_alloc)
    int fd = tun_alloc(tun_name);
    if (fd < 0) {
        std::cerr << "Error allocating TUN device\n";
        return 1;
    }

    std::cout << "Successfully opened " << tun_name << ". Waiting for packets..." << std::endl;

    uint8_t buffer[2048];
    while (true) {
        // 2. 从 TUN 设备读取原始数据包 (IP 层数据)
        ssize_t nread = read(fd, buffer, sizeof(buffer));
        if (nread < 0) {
            perror("read");
            break;
        }

        // 3. 基础校验：至少得有一个 IP 头 (20字节)
        if (nread < 20) continue;

        // 4. 解析 IP 头部
        const auto* ip = reinterpret_cast<const IPHeader*>(buffer);

        // 5. 检查是否为 IPv4 (版本号在第一个字节的高4位)
        if ((buffer[0] >> 4) != 4) continue;

        handle_ip_packet(fd, buffer, static_cast<size_t>(nread));

        if (ip->protocol == PROTO_ICMP) {
            std::cout << "Handled ICMP packet from " << ipv4_to_string(ip->src_addr) << std::endl;
        } else if (ip->protocol == PROTO_TCP) {
            std::cout << "Handled TCP packet from " << ipv4_to_string(ip->src_addr) << std::endl;
        }
    }

    close(fd);
    return 0;
}
