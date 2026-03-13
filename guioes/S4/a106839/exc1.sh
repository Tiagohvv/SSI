#!/bin/bash

# exc1
gcc -o backupssi backupssi.c
sudo chown root:root backupssi
sudo chmod 4755 backupssi
./backupssi

# exc2
# A vulnerabilidade presente é apesar de voltar a fazer setuid do utilizador inicial, o fd da diretoria /root/backupssi nunca foi fechado.
# Logo, através da shell criada pelo programa, era possível ainda aceder a esse fd apesar de não ter as permissões de root, e assim ler o conteúdo da diretoria /root/backupssi.

# exc3
# O exploit programado para usufruir desta quebra encontra-se no ficheiro 'exploit1.c'.

# exc4
# foi adicionado um close do fd antes de voltar ao utilizador original
