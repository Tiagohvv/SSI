#!/bin/bash

# Exercício 1
getfacl porto.txt

# Exercício 2
setfacl -m g:grupo-ssi:w porto.txt

# Exercício 3
getfacl porto.txt
# Observa-se que a ACL mudou, aparecendo a entrada "group:grupo-ssi:-w-", evidenciando explicitamente a permissão adicionada e recalculando a 'mask'.

# Exercício 4
su pedro
echo "conteudo extra" >> porto.txt
cat porto.txt
# Consigo escrever (>>), no entanto, a leitura com o comando 'cat' é barrada porque apenas se conferiu permissão de escrita (w) ao grupo na ACL.