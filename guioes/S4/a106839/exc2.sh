#!/bin/bash

# exc1
gcc -o passwdleak passwdleak.c
sudo chown root:root passwdleak
sudo chmod 4755 passwdleak
./passwdleak

# exc2
# A vulnerabilidade presente é que o programa abre /etc/passwd com permissões de escrita (O_WRONLY | O_APPEND) enquanto corre como root (SUID),
# mas não fecha o file descriptor antes de fazer setuid e lançar a shell.
# Logo, através da shell continuamos com permissões de escrita sobre /etc/passwd.

# exc3
# Dentro da shell lançada pelo passwdleak, o fd 3 está aberto em modo de escrita sobre /etc/passwd.
# É possível explorar isto diretamente em bash:
# echo 'ssihacker::0:0::/root:/bin/sh' >&3
# Isto adiciona uma entrada ao /etc/passwd com UID 0 e sem password, criando um utilizador com privilégios de root.

# exc4
# As implicações práticas são graves: qualquer utilizador que execute o programa consegue escrever no /etc/passwd como root.
# Ao adicionar a entrada ssihacker::0:0::/root:/bin/sh, cria-se um utilizador com UID 0 (root) sem password.
# Fazendo login como ssihacker (e.g. via su ssihacker), obtém-se uma shell root sem necessitar de qualquer credencial.

# exc5
# A correção consiste em adicionar close(fd) antes de setuid(getuid()), tal como já foi feito.
# Desta forma, o file descriptor de /etc/passwd é fechado antes de se fazer o drop de privilégios e lançar a shell,
# impedindo que a shell herde qualquer fd com acesso privilegiado ao ficheiro.
# O processo filho (shell) deixa de ter qualquer forma de aceder ou escrever em /etc/passwd.
