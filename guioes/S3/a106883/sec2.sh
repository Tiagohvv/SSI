#!/bin/bash

# Exercício 0
cat /etc/passwd
cat /etc/group

# Exercício 1
sudo adduser nuno
sudo adduser pedro
sudo adduser tiago

# Exercício 2
sudo groupadd grupo-ssi
sudo gpasswd grupo-ssi
sudo usermod -a -G grupo-ssi nuno
sudo usermod -a -G grupo-ssi pedro
sudo usermod -a -G grupo-ssi tiago
sudo groupadd par-ssi
sudo gpasswd par-ssi
sudo usermod -a -G par-ssi nuno
sudo usermod -a -G par-ssi pedro

# Exercício 3
# No ficheiro /etc/passwd, foram criados os 3 users (nuno, pedro, tiago). No ficheiro /etc/group, foram criados os 2 grupos, grupo-ssi, com os utilizadores (nuno, pedro, tiago) e o grupo par-ssi (nuno e pedro)).

# Exercício 4
sudo chown nuno braga.txt

# Exercício 5
cat braga.txt

# Exercício 6
su nuno

# Exercício 7
id
# Com o comando id foi impresso o meu id e os grupos a que pertenço.
groups
# Com o comando groups foi impresso os grupos a que pertenço.

# Exercício 8
cat braga.txt
# O utilizador tem permissões de leitura no ficheiro braga.txt, por isso consegue ler o ficheiro.

# Exercício 9
cd dir2
# O utilizador não tem permissões de execução no diretório dir2, logo não consegue aceder à diretoria.