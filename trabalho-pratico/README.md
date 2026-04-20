# Relatório de Projeto: Serviço de Mensagens E2EE (End-to-End Encrypted)

**Data:** 15/04/2026 | **Disciplina:** Segurança em Sistemas Informáticos | **Curso:** Licenciatura em Engenharia Informática

### Autores

| Número | Nome                                            |
|--------|-------------------------------------------------|
| 107317 | Nuno Miguel Paiva Fernandes                     |
| 106883 | Tiago Filipe Sousa Rodrigues Faria Alves        |
| 106839 | Pedro Herculano Soares Oliveira do Lago Esteves |
---

## Índice

1. [Introdução](#introdução)
2. [Arquitetura do Sistema](#arquitetura-do-sistema)
3. [Implementação](#implementação)
   1. [Comunicação servidor-cliente](#comunicação-servidor-cliente)
   2. [Protocolo Station-To-Station](#protocolo-station-to-station)
   3. [Estrutura do processo de serialização/deserialização](#estrutura-do-processo-de-serializaçãodeserialização)
   4. [Autoridade Certificadora](#autoridade-certificadora)
   5. [Comunicação offline](#comunicação-offline)
   6. [Comunicação descentralizada](#comunicação-descentralizada)
4. [Requisitos de Segurança](#requisitos-de-segurança)
5. [Garantias de segurança](#garantias-de-segurança)
6. [Possiveis Melhorias na segurança](#Possiveis-Melhorias-na-segurança)
7. [Guia de utilização](#guia-de-utilização)
8. [Conclusão](#conclusão)

## Introdução

O presente relatório descreve o desenvolvimento de um serviço de mensagens E2EE (End-to-End Encrypted) implementado em Python. O objetivo deste projeto é criar um sistema de comunicação seguro, onde as mensagens trocadas entre os usuários são criptografadas de ponta a ponta, garantindo a confidencialidade e a integridade das comunicações.

## Arquitetura do Sistema

O sistema baseia-se num modelo cliente-servidor, onde o servidor atua como um ponto central de
coordenação e o cliente como a interface de cada utilizador.

Servidor: Deve funcionar continuamente, aguardando conexões de clientes. É responsável pela
gestão de utilizadores, encaminhamento de mensagens e armazenamento de metadados
necessários (como listas de contactos). Deve garantir a persistência dos dados dos utilizadores
com o mesmo rigor de segurança aplicado às mensagens.

Cliente: Cada utilizador utiliza uma instância da aplicação cliente. Após estabelecer uma conexão
segura com o servidor, a aplicação deve funcionar como um interpretador de comandos textuais,
permitindo o envio/receção de mensagens e gestão de contactos. Detalhes concretos sobre os
comandos ficam ao critério dos alunos.

Identidade: Cada utilizador possui um identificador único. O suporte (ou não) de múltiplas
sessões simultâneas para o mesmo utilizador fica ao critério dos alunos.

Comunicação: Recomenda-se a utilização de sockets TCP para a comunicação entre entidades.
Embora o projeto possa ser apenas executado localmente ( localhost ), a arquitetura deve
prever a separação lógica entre cliente e servidor


## Implementação

### Comunicação servidor-cliente

### Protocolo Station-To-Station

### Estrutura do processo de serialização/deserialização




### Autoridade Certificadora 

### Comunicação offline

### Comunicação descentralizada



## Requisitos de Segurança

A segurança é o pilar central deste projeto. Os alunos são responsáveis por desenhar e implementar o
protocolo de segurança, respeitando os seguintes pontos:

Assume-se que o servidor é honesto mas curioso, i.e., confia-se no servidor para efeitos de
integridade e da implementação dos aspetos funcionais e de gestão de identidades, mas não para
efeitos de confidencialidade dos dados armazenados e trocados.

Assume-se que um atacante pode efetuar ataques de man-in-the-middle e tentar comprometer
ativamente a rede de comunicação. Dessa forma, a confidencialidade e integridade de todas as
comunicações e informações dos utilizadores devem ser sempre asseguradas.

A autenticidade de toda a comunicação entre utilizadores e servidor deve também ser
assegurada. No design mais simples, assume-se que todos os intervenientes terão pré-partilhado
as suas identidades entre si de forma confiável. Utilização de PKI ou outras formas de gestão de
identidades seão considerados uma valorização.

## Garantias de segurança


## Possiveis Melhorias na segurança

## Guia de utilização

## Conclusão