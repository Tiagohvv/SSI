#!/bin/bash

# Exercício 1
# Compilação do programa em C que imprime o ficheiro (assumindo que o código foi guardado em leitor.c)
gcc leitor.c -o programa_leitor

# Exercício 2
sudo adduser userssi

# Exercício 3
sudo chown userssi braga.txt programa_leitor

# Exercício 4
exit
./programa_leitor braga.txt
# A execução falha ao ler o ficheiro, uma vez que o utilizador real e efetivo que corre o programa não tem quaisquer permissões de leitura sobre braga.txt (as permissões são do dono 'userssi').

# Exercício 5
sudo chmod u+s programa_leitor

# Exercício 6
./programa_leitor braga.txt
# Desta vez a impressão atua com sucesso. O bit de 'setuid' (s) faz com que, durante a execução do programa, o nosso utilizador efetivo se altere provisoriamente para o dono do executável ('userssi'), que é igualmente o dono de braga.txt e possui permissões de leitura sobre ele.