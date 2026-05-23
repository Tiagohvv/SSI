# Relatório de Projeto: Serviço de Mensagens E2EE (End-to-End Encrypted)

**Data:** 23/05/2026 | **Disciplina:** Segurança em Sistemas Informáticos | **Curso:** Licenciatura em Engenharia Informática

### Autores

| Número | Nome                                            |
|--------|-------------------------------------------------|
| a107317 | Nuno Miguel Paiva Fernandes                     |
| a106883 | Tiago Filipe Sousa Rodrigues Faria Alves        |
| a106839 | Pedro Herculano Soares Oliveira do Lago Esteves |
---

## Índice

1. [Introdução](#introdução)
2. [Arquitetura do Sistema](#arquitetura-do-sistema)
3. [Implementação](#implementação)
   1. [Comunicação servidor-cliente](#comunicação-servidor-cliente)
   2. [Protocolo Station-To-Station](#protocolo-station-to-station)
   3. [Estrutura do processo de serialização/desserialização](#estrutura-do-processo-de-serializaçãodesserialização)
   4. [Autoridade Certificadora](#autoridade-certificadora)
   5. [Distribuição de prekeys e X3DH](#distribuição-de-prekeys-e-x3dh)
   6. [Comunicação offline](#comunicação-offline)
   7. [Contactos e comunicação em grupo](#contactos-e-comunicação-em-grupo)
4. [Requisitos de Segurança](#requisitos-de-segurança)
5. [Garantias de segurança](#garantias-de-segurança)
6. [Possíveis Melhorias na segurança](#possíveis-melhorias-na-segurança)
7. [Guia de utilização](#guia-de-utilização)
8. [Conclusão](#conclusão)

## Introdução

O relatório descreve o desenvolvimento de um serviço de mensagens E2EE (End-to-End Encrypted) implementado em Python, relativo ao Trabalho Prático da Unidade Curricular de Segurança em Sistemas Informáticos. O objetivo deste projeto é criar um sistema de comunicação seguro, onde as mensagens trocadas entre os utilizadores são cifradas de ponta a ponta, garantindo a confidencialidade e a integridade das comunicações.

## Arquitetura do Sistema

O sistema baseia-se num modelo cliente-servidor, onde o servidor atua como intermediário e o cliente como a interface de cada utilizador. Esta arquitetura permite a identificação de utilizadores, a entrega de mensagens e a sincronização de contactos, sem retirar ao cliente a responsabilidade pela cifragem de ponta a ponta.

O servidor funciona continuamente à espera de ligações TCP. A sua responsabilidade é autenticar sessões, manter a informação necessária para encaminhamento, guardar certificados, distribuir chaves, gerir contactos e grupos, e manter filas temporárias para destinatários offline. O servidor conhece metadados necessários ao funcionamento do sistema, mas não precisa de conhecer o conteúdo das mensagens entre utilizadores.

Cada cliente está associado a um utilizador. Após estabelecer uma sessão segura com o servidor, a aplicação permite gerir contactos, participar em grupos e trocar mensagens cifradas. Para garantir a segurança, o utilizador possui uma chave privada local, um certificado e material criptográfico que permite a receção de mensagens mesmo quando não se encontra online.

A comunicação foi desenhada para separar três planos diferentes:
- **Ligação segura cliente-servidor**: protege os comandos e pedidos enviados ao servidor;
- **Comunicação end-to-end entre utilizadores**: assegura a proteção do conteúdo das mensagens;
- **Persistência local e no servidor**: guarda a informação estritamente necessária para retomar conversas, contactos e entregas pendentes.


## Implementação

### Comunicação servidor-cliente

A comunicação utiliza sockets TCP, sobre os quais foi implementado um protocolo ao nível da aplicação. Este protocolo consiste no envio do comprimento de cada pacote antes do conteúdo, permitindo a reconstrução precisa dos dados no recetor.

A segurança da aplicação foi desenhada para ser independente do canal de transporte. Assim a confidencialidade e a autenticação são tratadas ao nível da aplicação. Após o estabelecimento da ligação, cliente e servidor negociam uma chave de sessão que passa a cifrar toda a comunicação. Isto impede que um atacante consiga intercetar comandos ou mensagens encaminhadas pelo servidor.

Cada cliente ligado é representado por uma instância própria no servidor, onde são guardados dados como o nome de utilizador, o socket correspondente, a chave de sessão e o certificado apresentado pelo cliente. Assim, o servidor consegue distinguir utilizadores, encaminhar pacotes para o destinatário correto e guardar mensagens quando o destinatário não se encontra online.

Mesmo existindo uma ligação segura entre cada cliente e o servidor, o sistema foi desenhado para que as mensagens entre utilizadores possam continuar cifradas de ponta a ponta. Ou seja, o servidor encaminha os pacotes, mas não necessita de conhecer o conteúdo da mensagem final. Esta separação é essencial: o transporte isola a ligação ao servidor e a cifragem ponta a ponta protege o conteúdo entre utilizadores.

Abaixo apresenta-se o fluxo de processamento de pacotes durante a **utilização** do túnel seguro estabelecido para o envio de mensagens e comandos:

![ServerClient](images/ServerClient.png)

### Protocolo Station-To-Station

O protocolo Station-To-Station (STS) é um protocolo de acordo de chaves autenticado. A sua função é permitir que duas entidades estabeleçam uma chave partilhada através de Diffie-Hellman, mas evitando que um atacante consiga interpor-se no processo e executar um ataque man-in-the-middle. Para isso, o protocolo combina três ideias principais: chaves Diffie-Hellman efémeras, assinaturas digitais e certificados.

No projeto, o cliente começa por gerar uma chave efémera de curva elíptica e envia a sua chave pública ao servidor. O servidor gera também uma chave efémera, calcula o segredo partilhado com a chave pública recebida e assina a concatenação das chaves públicas Diffie-Hellman. De seguida, envia ao cliente a sua chave pública efémera, o seu certificado e a assinatura. O cliente verifica a assinatura usando a chave pública presente no certificado do servidor. Se a verificação for bem-sucedida, o cliente sabe que a chave Diffie-Hellman recebida pertence efetivamente ao servidor esperado.

Depois disso, ambos os lados derivam uma chave simétrica a partir do segredo partilhado usando HKDF com SHA-256. Esta derivação transforma o segredo bruto produzido pelo ECDH numa chave adequada para cifragem simétrica através de Fernet. Esta tecnologia utiliza AES-CBC com HMAC-SHA256, garantindo que qualquer modificação nos pacotes durante o transporte seja imediatamente detetada através da verificação do HMAC.

Na última fase do protocolo, o cliente envia ao servidor o seu certificado e uma assinatura sobre as chaves Diffie-Hellman usadas na negociação. Esta mensagem já é enviada dentro do canal cifrado. O servidor verifica a assinatura com a chave pública do certificado do cliente, confirmando que o cliente possui a chave privada correspondente. Desta forma, o protocolo fornece autenticação mútua e cria uma chave de sessão que não é enviada pela rede.

A utilização de chaves efémeras também contribui para a propriedade de perfect forward secrecy. Como a chave de sessão é efemera, a exposição futura de uma chave privada de longo prazo não permite, por si só, reconstruir automaticamente chaves de sessão antigas.

O processo de estabelecimento da ligação física, negociação de chaves para criação do túnel seguro (STS) e a posterior autenticação do utilizador (Login) está representado no seguinte diagrama de sequência:

![STS](images/STS.png)

### Estrutura do processo de serialização/desserialização

Para que cliente e servidor interpretem os dados da mesma forma, o projeto define uma camada própria de serialização e desserialização de pacotes. Cada mensagem enviada pela rede começa com um identificador do tipo de pacote, seguido pelo payload correspondente. Este identificador permite ao recetor decidir que classe deve ser usada para reconstruir o objeto original.

Os campos de tamanho variável, como nomes de utilizador, certificados, assinaturas e texto cifrado, são antecedidos pelo respetivo comprimento. Esta técnica evita ambiguidades durante a leitura dos bytes e permite transportar dados binários arbitrários, incluindo certificados X.509 em formato PEM e assinaturas digitais. Assim, o protocolo aplicacional mantém uma estrutura previsível e independente do conteúdo concreto de cada campo.

Esta camada é usada tanto para pacotes funcionais, como login, envio de mensagens, pedidos de certificados, gestão de contactos e grupos, como para pacotes de segurança, como as mensagens do protocolo STS, os bundles de prekeys e os pacotes de mensagens cifradas. A existência de uma serialização explícita torna o protocolo mais fácil de validar e mais escalável caso seja necessário adicionar novos tipos de mensagens.

### Autoridade Certificadora 

A Autoridade Certificadora (CA) é o elemento responsável por associar identidades a chaves públicas. Num sistema com cifragem assimétrica, possuir uma chave pública não é suficiente, é necessário também saber a quem essa chave pertence. Os certificados X.509 resolvem este problema ao conterem uma identidade, uma chave pública e uma assinatura da CA. Se a CA for confiável, a assinatura permite validar que aquela chave pública está associada à identidade indicada no certificado.

Neste projeto é usado um script que simula uma PKI local. O processo de configuração gera uma chave privada para a CA raiz e um certificado autoassinado que representa essa autoridade. A mesma CA assina o certificado do servidor e pode também assinar certificados de clientes através de pedidos CSR. Um CSR contém a chave pública do cliente e a identidade pretendida; o servidor, atuando com acesso à CA local, valida o pedido e emite um certificado assinado.

Durante o STS, os certificados são usados para verificar as assinaturas aplicadas sobre as chaves Diffie-Hellman. Assim, a autenticação não depende apenas de uma chave recebida no momento, mas sim de uma cadeia de confiança previamente estabelecida pela CA. O certificado do servidor permite ao cliente autenticar o servidor, e o certificado do cliente permite ao servidor autenticar o cliente.

Os certificados dos clientes são também usados na comunicação end-to-end. A chave pública associada ao certificado funciona como identity key do utilizador, permitindo verificar assinaturas e autenticar o material de prekeys publicado no servidor. Quando um utilizador pretende enviar uma mensagem a outro, obtém do servidor o bundle criptográfico do destinatário e valida a sua assinatura antes de derivar a chave usada para proteger a mensagem.

Na prática, a CA funciona como a base de confiança do sistema. Sem uma autoridade certificadora, um atacante poderia substituir chaves públicas e fazer-se passar por outro utilizador. Com certificados assinados, a aplicação passa a ter um mecanismo para detetar substituições indevidas de identidade, desde que a chave da CA permaneça protegida.

O fluxo de ciclo de vida, submissão de CSR e verificação de certificados na infraestrutura está representado no seguinte diagrama de sequência:

![Certificates](images/Certeficates.png)

### Distribuição de prekeys e X3DH

Para permitir comunicação cifrada mesmo quando o destinatário está offline, o projeto adota uma lógica baseada em X3DH. Cada cliente mantém uma identity key associada à sua identidade, uma signed prekey de médio prazo e um conjunto de one-time prekeys. A signed prekey é assinada pela identity key, para que outros utilizadores possam confirmar que aquele material foi efetivamente publicado pelo dono da identidade.

Quando um utilizador inicia sessão, disponibiliza ao servidor a sua signed prekey e, quando necessário, novas one-time prekeys. O servidor passa a funcionar como diretório de material público: guarda as chaves necessárias para que outros clientes possam iniciar uma conversa, mas não recebe as chaves privadas correspondentes. As one-time prekeys são consumidas individualmente quando são entregues a um remetente, reduzindo a reutilização do mesmo material criptográfico em várias mensagens.

Ao enviar uma mensagem, o remetente pede ao servidor o bundle de prekeys do destinatário. Esse bundle contém a identity key pública, a signed prekey pública, a assinatura da signed prekey e, se ainda existir stock, uma one-time prekey. O remetente valida a assinatura da signed prekey e gera uma chave efémera própria. A chave final resulta da combinação de vários segredos Diffie-Hellman: identity key do remetente com signed prekey do destinatário, chave efémera do remetente com identity key do destinatário, chave efémera do remetente com signed prekey do destinatário e, quando disponível, chave efémera do remetente com one-time prekey do destinatário.

A chave derivada deste processo não é usada diretamente como texto da mensagem. A mensagem é cifrada com uma chave simétrica própria usando AES-GCM, um modo de cifragem autenticada (AEAD) que protege tanto a confidencialidade como a integridade do conteúdo. A chave dessa mensagem é depois protegida com a chave derivada pelo X3DH. Isto separa a cifragem do conteúdo da negociação de segredo, permite transportar mensagens privadas e de grupo com a mesma base criptográfica e limita o impacto de cada chave ao contexto da mensagem correspondente.

O pacote enviado ao destinatário inclui apenas material público ou cifrado: a chave pública efémera do remetente, a assinatura, o certificado do remetente, a one-time prekey usada quando existe, a chave da mensagem cifrada e o texto cifrado. O destinatário valida a assinatura, localiza a sua chave privada correspondente à one-time prekey usada, deriva o mesmo segredo X3DH e só depois recupera a chave que permite decifrar a mensagem.

O diagrama seguinte ilustra o fluxo completo de obtenção do bundle, validação de assinaturas das prekeys (onde o remetente valida a assinatura da SPK que o destinatário gerou e assinou com a sua chave privada), cálculo do X3DH e decifragem final:

![MessageToClient](images/MessageToClient.png)

### Comunicação offline

A comunicação offline permite que uma mensagem seja enviada mesmo quando o destinatário não está ligado ao servidor no momento do envio. Neste cenário, o servidor deixa de atuar apenas como encaminhador imediato e passa também a desempenhar o papel de fila temporária de mensagens. Quando recebe uma mensagem destinada a um utilizador ausente, guarda o pacote associado ao nome do destinatário. Quando esse utilizador faz login, o servidor entrega todas as mensagens pendentes.

Este mecanismo é particularmente relevante num sistema de mensagens, porque os utilizadores não estão necessariamente online ao mesmo tempo. Sem suporte offline, a entrega dependeria da presença simultânea de remetente e destinatário. Com uma fila de mensagens, o servidor consegue desacoplar o momento de envio do momento de receção.

Do ponto de vista de segurança, é importante que o servidor apenas armazene pacotes cifrados. No projeto, as mensagens offline são guardadas como pacotes de mensagem cifrada, incluindo o texto cifrado, a chave pública efémera usada no X3DH, a assinatura do remetente, o certificado do remetente, a one-time prekey usada quando existe e a chave da mensagem protegida. Isto significa que o servidor consegue guardar e entregar a mensagem, mas não consegue ler o seu conteúdo.

Quando o destinatário recebe a mensagem, verifica a assinatura do remetente, deriva a chave de transporte através da chave resultante do X3DH e só depois recupera a chave simétrica que decifra o conteúdo. Assim, a segurança end-to-end mantém-se mesmo quando a mensagem passa algum tempo armazenada no servidor. O servidor conhece metadados necessários à entrega, como o destinatário e o momento aproximado em que a mensagem foi guardada, mas não necessita de conhecer o texto da mensagem.

O servidor também monitoriza o stock de one-time prekeys. Quando um utilizador fica com poucas chaves disponíveis, é feito um pedido de reposição para que esse cliente gere e publique novas OPKs. Este mecanismo é importante porque a segurança pretendida depende de evitar a reutilização sistemática da mesma prekey para vários remetentes.

### Contactos e comunicação em grupo

A aplicação mantém uma lista de contactos por utilizador. Quando um contacto é adicionado, o cliente confirma primeiro se existe uma identidade correspondente através do servidor. Os contactos são persistidos localmente no cliente e sincronizados com o servidor, permitindo que a lista seja recuperada em sessões futuras. Esta sincronização não inclui o conteúdo das conversas, serve apenas para reconstruir a lista de destinatários conhecidos.

As conversas privadas são organizadas em históricos locais. Cada mensagem recebida é associada ao remetente e marcada como lida ou não lida conforme a conversa esteja aberta no momento da receção. Esta informação melhora a experiência de utilização, mas não altera o modelo de segurança: o conteúdo das mensagens continua a ser protegido de ponta a ponta e apenas é guardado em claro no ambiente local do utilizador que o decifrou.

A comunicação em grupo é suportada através da criação de grupos com um identificador próprio, um nome e uma lista de membros. O servidor mantém a composição do grupo e distribui a informação de grupo aos participantes, incluindo utilizadores que estejam offline no momento da criação. A partir daí, cada mensagem de grupo é tratada como uma mensagem cifrada para múltiplos destinatários.

Para enviar uma mensagem de grupo, o remetente gera uma chave simétrica para cifrar uma única vez o conteúdo da mensagem. Depois prepara, para cada membro do grupo, um cabeçalho individual protegido com X3DH. Cada cabeçalho transporta a chave da mensagem cifrada especificamente para esse destinatário. Desta forma, o texto cifrado pode ser comum a todos os membros, mas a capacidade de obter a chave que o decifra é individual e depende do material criptográfico de cada participante.

O servidor não precisa de conhecer a chave do grupo nem o conteúdo da mensagem. A sua função é separar os cabeçalhos por destinatário, encaminhar a cada membro o material que lhe pertence e guardar a entrega para mais tarde se esse membro estiver offline. A segurança do grupo resulta, por isso, da combinação entre uma chave de mensagem comum e um envelope criptográfico individual para cada participante.

A arquitetura de envio e receção de mensagens cifradas em grupo está detalhada no seguinte fluxo de sequência:

![MessageToGroup](images/MessageToGroup.png)

## Requisitos de Segurança

A segurança é o pilar central deste projeto. O desenho assume que o servidor é necessário para autenticação, descoberta de utilizadores, distribuição de prekeys, contactos, grupos e encaminhamento de mensagens, mas não se deve confiar nele para a confidencialidade do conteúdo das conversas.

Assume-se que o servidor é honesto mas curioso: executa as operações funcionais esperadas, mas pode tentar observar os dados que passam por si ou que ficam temporariamente armazenados. Por esse motivo, as mensagens privadas e de grupo são cifradas antes de serem entregues ao servidor e só podem ser decifradas pelo destinatário final.

Assume-se também que um atacante pode observar a rede, interferir na comunicação e tentar ataques man-in-the-middle. Para responder a esse cenário, a ligação cliente-servidor é autenticada através de STS e certificados, enquanto a comunicação entre utilizadores valida identidades, assinaturas e material X3DH antes de aceitar uma mensagem como legítima.

A autenticação de utilizadores combina palavra-passe, certificado e posse da chave privada associada. A palavra-passe permite ao servidor controlar a conta, enquanto o certificado e as assinaturas demonstram a posse da identidade criptográfica. As palavras-passe não são guardadas diretamente, sendo armazenadas através de uma derivação com salt, reduzindo o impacto de uma exposição da base de dados.

## Garantias de segurança

O sistema garante confidencialidade de transporte entre cada cliente e o servidor depois do STS. Isto protege credenciais de login, pedidos de certificados, pedidos de prekeys, criação de grupos, contactos e pacotes encaminhados contra leitura direta por terceiros na rede.

O sistema garante autenticação mútua na sessão cliente-servidor. O servidor apresenta um certificado e assina o material Diffie-Hellman da sessão, o cliente também assina o material da negociação e apresenta o seu certificado. Assim, a chave de sessão fica associada às identidades envolvidas e não apenas a uma troca anónima de chaves.

Nas mensagens entre utilizadores, o sistema garante confidencialidade end-to-end porque o conteúdo é cifrado antes de chegar ao servidor. O servidor pode encaminhar e armazenar pacotes, mas não possui as chaves privadas necessárias para derivar a chave da mensagem nem para recuperar o texto original.

A integridade e autenticidade das mensagens são asseguradas pela combinação entre cifragem autenticada e assinaturas digitais ECDSA. O destinatário consegue detetar alterações no texto cifrado, na chave efémera ou na one-time prekey indicada através da falha na verificação da assinatura ou do tag de autenticação AEAD. Se a assinatura não corresponder à identidade do remetente ou se os dados tiverem sido alterados, a mensagem é rejeitada.

O uso de chaves efémeras no STS dá forward secrecy às sessões cliente-servidor. No caso das mensagens entre utilizadores, o X3DH com one-time prekeys melhora a forward secrecy das mensagens offline, porque cada OPK deve ser consumida uma única vez. Quando não existe OPK disponível, o sistema ainda consegue entregar mensagens através da signed prekey, mas com uma garantia mais fraca, porque passa a existir maior reutilização de material criptográfico.

O sistema também limita a confiança no servidor relativamente a grupos. O servidor conhece a composição do grupo e os destinatários de cada mensagem, mas não conhece a chave simétrica usada para cifrar o conteúdo nem consegue obter a chave individual entregue a cada membro.

## Possíveis Melhorias na segurança

Apesar das garantias implementadas, existem melhorias possíveis. A primeira seria reforçar a validação completa da cadeia de certificados em todos os momentos em que certificados são recebidos ou reutilizados. A existência de uma CA local cria uma base de confiança, mas essa confiança deve ser aplicada de forma consistente em todas as interações.

Outra melhoria seria introduzir rotação periódica das signed prekeys. Atualmente, as one-time prekeys reduzem a reutilização de chaves, mas a signed prekey continua a ser um ponto importante do protocolo. Uma rotação controlada reduziria o impacto de uma eventual exposição futura desse material.

Também seria possível evoluir a cifragem de mensagens para um modelo com Double Ratchet. O X3DH é adequado para iniciar sessões assíncronas, mas um ratchet por conversa permitiria renovar chaves a cada mensagem e melhorar as garantias de forward secrecy e post-compromise security em conversas longas.

Na comunicação em grupo, uma melhoria natural seria implementar gestão criptográfica de membros quando alguém entra ou sai de um grupo. Sem essa rotação, a composição do grupo fica dependente da gestão funcional feita pelo servidor. Com rotação de chaves de grupo, seria possível limitar de forma mais rigorosa o acesso futuro de membros removidos.

Por fim, a fila de mensagens offline poderia ser persistida de forma durável e acompanhada por políticas de expiração. O desenho atual permite entrega posterior, mas uma fila persistente com prazos de retenção, remoção após entrega e proteção adicional contra repetição tornaria o sistema mais robusto.

## Guia de utilização

Antes de iniciar o sistema, deve ser gerada a PKI local. Este passo cria a autoridade certificadora e o certificado do servidor, que são necessários para autenticar as sessões seguras.

```bash
python -m server.pki
```

Depois disso, o servidor pode ser iniciado e fica à espera de ligações dos clientes.

```bash
python -m server.server
```

Cada cliente é iniciado com o nome do utilizador. No primeiro acesso, o cliente cria o material local necessário e pede a palavra-passe. Se o utilizador ainda não existir, o servidor cria a conta; se já existir, a palavra-passe é validada.

```bash
python -m client.client --name alice --auto-request-cert
python -m client.client --name bob --auto-request-cert
```

Depois do login, o cliente apresenta um menu textual. A opção de adicionar contacto confirma a existência do utilizador no servidor antes de o guardar. As conversas privadas são abertas a partir da lista de contactos e as mensagens enviadas ficam cifradas de ponta a ponta. A opção de criação de grupo permite escolher contactos individuais e criar uma conversa com múltiplos membros.

Quando um destinatário está offline, a mensagem fica pendente no servidor e é entregue automaticamente no próximo login desse utilizador. Para o utilizador final, o envio funciona da mesma forma; a diferença está apenas no momento em que a entrega é concretizada.

## Conclusão

O projeto implementa um serviço de mensagens E2EE com separação clara entre transporte seguro, identidade criptográfica e cifragem de ponta a ponta. O servidor assume o papel de intermediário do sistema e o conteúdo das mensagens privadas e de grupo é protegido antes de chegar a este.

A combinação de STS, certificados, X3DH, one-time prekeys e cifragem autenticada permite suportar comunicação assíncrona, mensagens offline, contactos persistidos e grupos sem entregar ao servidor a capacidade de ler as conversas.
