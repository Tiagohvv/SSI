#!/bin/bash

# Exercício 0
cat /etc/passwd
cat /etc/group

# Exercício 1
sudo adduser pedro
sudo adduser tiago
sudo adduser nuno

# Exercício 2
sudo groupadd grupo-ssi
sudo usermod -aG grupo-ssi pedro
sudo usermod -aG grupo-ssi tiago
sudo usermod -aG grupo-ssi nuno

sudo groupadd par-ssi
sudo usermod -aG par-ssi pedro
sudo usermod -aG par-ssi tiago

# Exercício 3
# O ficheiro /etc/passwd passou a conter as novas contas (pedro, tiago, nuno). No ficheiro /etc/group é possível confirmar a criação dos grupos 'grupo-ssi' e 'par-ssi' com os respetivos membros.

# Exercício 4
sudo chown pedro braga.txt

# Exercício 5
cat braga.txt

# Exercício 6
su pedro

# Exercício 7
id
groups
# O comando id indica o UID, GID e todos os grupos onde o pedro está inserido. O comando groups foca-se apenas na lista de grupos a que pertenço.

# Exercício 8
cat braga.txt
# A leitura agora é bem sucedida em vez de dar erro, porque, como o utilizador atual (pedro) é o dono do ficheiro braga.txt, o sistema valida as permissões de leitura do possuidor.

# Exercício 9
cd dir2
# A operação falha (Permission denied), porque o pedro não possui permissão de execução (x) associada à diretoria dir2.