#!/bin/bash
# Exercício 1
Usar um NONCE mais que uma vez compromete a segurança da cifra já que seria sempre a mesma keystream, o que permitiria a um atacante realizar ataques linguísticos ou de força bruta para descobrir a chave de cifra e, consequentemente, o conteúdo cifrado. 
Além disso, o uso repetido de um NONCE pode levar a vulnerabilidades como ataques de replay, onde um atacante pode interceptar e reutilizar mensagens cifradas para enganar o destinatário.

# Exercício 2
Vai alterar apenas um bit.

# Exercício 3

No modo CBC, cada bloco depende do bloco anterior, se alterarmos 1 bit num bloco, o bloco fica completamente corrompido, n bloco seguinte 
apenas 1 bit é alterado, exatamente na mesma posição e nao há alteração no resto dos blocs.

No modo CTR, cada bloco é cifrado de forma independente, se alterarmos 1 bit num bloco, apenas esse bit é alterado no bloco decifrado, o resto do bloco permanece inalterado e os blocos seguintes não são afetados.

# Exercício 4


Se um atacante altera um bit num AES-CTR altera exatamente o mesmo bit após decifrar, o que faz com que o atacante possa modificar o conteúdo da mensagem sem conhecer a chave
No CBC, alterar bits provoca corrupção total de um bloco e alteração de 1 bit no bloco seguinte, ou seja, o atacante não consegue fazer alterações controladas
e o bloco fica ilegível o que faz o ataqe menos eficaz.


# Exercício 5
O salt é usado na KDF para derivar a chave a partir da password, evita rainbow table attacks, impede que duas passwords iguais produzam a mesma chave e garante unicidade na derivação da chave.
O nonce é usado pelo ChaCha20 para gerar o keystream e garante que cada cifragem usa um keystream diferente evitando a reutilização do keystream.