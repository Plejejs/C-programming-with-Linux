# cchat

Peer to peer chat in C. Programs find each other on the local network with UDP
broadcast and then talk directly over TCP. Messages are encrypted (libsodium).

## Build

```
sudo apt install libsodium-dev
make
```

## Run

```
./cchat alice
./cchat bob        (in another terminal or on another computer)
```

When bob shows up, type `/connect bob` in alice's terminal. Then just type messages.

Commands:

- `/peers` - who was found / who is connected
- `/connect <name>` or `/connect <ip:port>`
- `/whoami` - your addresses
- `/quit`

Text goes to everyone you are connected to, so with 3+ people it's a group chat
(everyone connects to everyone).

## Different networks

Both run `/whoami` and send each other the "other networks" address (or the
IPv6 one if both have it). Then both type `/connect <address of the other>` at
about the same time. It keeps retrying for 30 seconds.

This uses TCP hole punching, so it doesn't work if a router uses symmetric NAT
(some mobile networks do). IPv6 usually works.

## Files

- `chat.h` - constants, structs, the frame format
- `frame.c` - packing/unpacking frames
- `crypto.c` - key exchange and encryption
- `discover.c` - UDP broadcast discovery
- `stun.c` - getting the public address from a STUN server
- `net.c` - TCP connections
- `main.c` - main loop and commands
