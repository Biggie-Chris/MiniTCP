# Mini TCP/IP Stack

This project uses a Linux TUN device to receive raw IPv4 packets and handle:

- ICMP Echo Request -> Echo Reply
- TCP passive open on any destination port
- TCP three-way handshake
- TCP payload echo
- TCP close with ACK + FIN

## Build

Build everything:

```bash
make
```

## Run Unit Tests

```bash
make test
```

The tests cover:

- ICMP echo reply packet generation
- TCP SYN -> SYN+ACK handshake path
- TCP ACK transition to `ESTABLISHED`
- TCP payload ACK + echo response
- TCP FIN -> ACK + FIN close path

## Run With TUN

Start the stack with privileges that allow `TUNSETIFF`:

```bash
make run
```

In another terminal, configure `tun0`:

```bash
sudo ip addr add 10.0.0.1/24 dev tun0
sudo ip link set tun0 up
```

## ICMP Manual Test

```bash
ping 10.0.0.2
```

Expected result:

- `ping` sends Echo Request to `10.0.0.2`
- the program reads the packet from `tun0`
- the stack sends Echo Reply back to `10.0.0.1`

## TCP Manual Test

Open a TCP client to any port on `10.0.0.2`. For example:

```bash
nc 10.0.0.2 8080
```

Type some text and press Enter. The current stack will echo the payload back.

To close the connection, terminate `nc` with `Ctrl+C` or EOF. The stack replies with ACK and FIN.

## Troubleshooting

If ICMP or TCP packets do not reach the program, check:

```bash
ip addr show tun0
ip route get 10.0.0.2
```

If `sudo ./tun_alloc` fails with `ioctl TUNSETIFF 失败`, the process does not have `CAP_NET_ADMIN` or root privileges.
