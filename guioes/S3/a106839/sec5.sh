#!/bin/bash
# Exercício 1
capsh --print

# Exercício 2
gcc webserver.c -o meu_webserver

./meu_webserver 4050

# Exercício 3
./meu_webserver 80
# Ocorreu um erro no 'bind', dado que as portas inferiores a 1024 são portas privilegiadas e restritas ao utilizador root no sistema operativo.

sudo setcap cap_net_bind_service+ep meu_webserver
./meu_webserver 80
# Graças à capability concedida com o comando setcap, o programa adquire apenas o nível de privilégio estritamente necessário para associar portas restritas (bypassando a limitação), sem ser forçado a correr no contexto perigoso de root total.