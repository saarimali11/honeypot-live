# VM setup

The trap runs on Oracle Cloud's Always Free tier. It's the tiny VM.Standard.E2.1.Micro
(1 core, 1 GB RAM) running Ubuntu 22.04 in the Toronto region. It costs nothing as long
as I never upgrade the account.

## What I did before putting anything on it
- Updated everything and rebooted into the new kernel, since this box is going to get
  attacked on purpose.
- Added 2 GB of swap. 1 GB of RAM isn't enough for Docker + Cowrie, and without swap it
  just crashes when memory runs out.
- Moved my own SSH login to port 22222, keys only, no root login. Port 22 is the port bots
  hit, so I left it free for the fake server.

## The firewall thing that got me
Oracle has two firewalls, and a port has to be open in both of them or the connection just
hangs:
1. The security list on the cloud network (ingress rule for TCP 22222)
2. iptables on the VM itself. The ACCEPT rule has to go above the REJECT rule, then
   `netfilter-persistent save` so it survives a reboot.

I also tested the new port in a second terminal before closing port 22, so I couldn't
lock myself out.
