#!/bin/sh
# Locks down what the Cowrie container can reach on the internet.
# Attackers can still connect in, but the trap itself can only do DNS and web downloads.
# Run once on the VM, then: sudo netfilter-persistent save

NET=172.18.0.0/16   # the Docker network Cowrie runs on

# replies to attackers who connected in
iptables -I DOCKER-USER 1 -s $NET -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
# DNS so it can look up domains
iptables -I DOCKER-USER 2 -s $NET -p udp --dport 53 -j RETURN
iptables -I DOCKER-USER 3 -s $NET -p tcp --dport 53 -j RETURN
# web, so wget/curl in the fake shell can still grab malware samples
iptables -I DOCKER-USER 4 -s $NET -p tcp -m multiport --dports 80,443 -j RETURN
# everything else gets dropped
iptables -I DOCKER-USER 5 -s $NET -j DROP
