#!/bin/bash
# Exercício 1
capsh --print

# Exercício 2
gcc webserver.c -o webserver

./webserver 4050

# Exercício 3
./webserver 50
# O programa não conseguiu ser executado, pois o utilizador não tem permissões de bind a portas inferiores a 1024.

sudo setcap CAP_NET_BIND_SERVICE+ep webserver
# Com o comando setcap, foi atribuída a permissão de bind a portas inferiores a 1024 ao executável webserver, permitindo que este possa ser executado por um utilizador sem privilégios de root. 