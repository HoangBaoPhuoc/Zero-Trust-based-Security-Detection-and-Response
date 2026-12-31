# source me: run a command on a node -> n <host> <cmd>
SO="-i $HOME/.ssh/ztlab-key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=15 -o BatchMode=yes"
n() { local h="$1"; shift; case "$h" in
 aws_bastion) ssh $SO ubuntu@13.236.193.30 "$@";; aws_gateway) ssh $SO ubuntu@16.178.170.56 "$@";;
 os_gateway) ssh $SO ubuntu@172.10.10.168 "$@";;
 aws_master) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@13.236.193.30" ubuntu@10.10.1.10 "$@";; aws_w1) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@13.236.193.30" ubuntu@10.10.1.11 "$@";;
 aws_w2) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@13.236.193.30" ubuntu@10.10.1.12 "$@";; aws_security) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@13.236.193.30" ubuntu@10.10.1.20 "$@";;
 aws_siem) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@13.236.193.30" ubuntu@10.10.2.10 "$@";;
 os_master) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@172.10.10.168" ubuntu@192.168.101.11 "$@";; os_w1) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@172.10.10.168" ubuntu@192.168.101.12 "$@";;
 os_w2) ssh $SO -o ProxyCommand="ssh $SO -W %h:%p ubuntu@172.10.10.168" ubuntu@192.168.101.13 "$@";; esac; }
NODES="aws_bastion aws_gateway aws_security aws_siem aws_master aws_w1 aws_w2 os_gateway os_master os_w1 os_w2"
