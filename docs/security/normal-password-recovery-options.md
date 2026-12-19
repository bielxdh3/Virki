# Recuperação da senha normal

Este contrato cobre a senha normal de login de contas USER e ADMIN. A credencial administrativa separada e a ativação de convites têm fluxos próprios e não podem usar estas confirmações.

## Métodos

A pessoa escolhe exatamente dois métodos distintos. Nenhum método funciona sozinho, e uma seleção repetida não conta como dois métodos.

| Identificador | Métodos exigidos |
| --- | --- |
| PASSKEY_EMAIL | Chave de acesso e código enviado ao e-mail cadastrado |
| TOTP_EMAIL | Código atual do aplicativo autenticador e código enviado ao e-mail cadastrado |
| PASSKEY_TOTP | Chave de acesso e código atual do aplicativo autenticador |
| EMAIL_RECOVERY_CODE | Código enviado ao e-mail cadastrado e código de reserva |
| PASSKEY_RECOVERY_CODE | Chave de acesso e código de reserva |
| TOTP_RECOVERY_CODE | Código atual do aplicativo autenticador e código de reserva |
| EMAIL_ADMIN | Código enviado ao e-mail cadastrado e aprovação de outro ADMIN |
| PASSKEY_ADMIN | Chave de acesso e aprovação de outro ADMIN |
| TOTP_ADMIN | Código atual do aplicativo autenticador e aprovação de outro ADMIN |
| RECOVERY_CODE_ADMIN | Código de reserva e aprovação de outro ADMIN |

O servidor aceita somente esses pares e valida a política novamente ao iniciar, verificar as confirmações, aprovar e concluir a solicitação. A interface não é uma barreira de autorização. Pedidos antigos que contenham somente código de reserva são inválidos para conclusão; a pessoa precisa iniciar uma solicitação com dois métodos válidos.

O pedido fica vinculado de forma imutável aos dois métodos escolhidos. Para mudar a seleção, é necessário iniciar outro pedido com consentimento explícito para substituir o progresso anterior neste navegador. Cookies, links, dispositivos lembrados e a troca posterior do e-mail não contam como método de recuperação.

## Disponibilidade e privacidade

A página mostra uma lista única de caixas de seleção, uma por método, com a instrução “Marque 2”. Ao selecionar dois métodos, as outras caixas ficam desativadas. O botão só é habilitado quando exatamente dois métodos estão selecionados. O ADMIN que aprova aparece como opção somente quando hasIndependentAdministratorForRole confirma outro ADMIN independente e ativo. O servidor repete essa verificação e impede autoaprovação.

A lista não depende dos métodos cadastrados na conta e não revela sua inscrição. A opção de chave de acesso também respeita a configuração global da superfície, sem consultar as credenciais da conta antes de exibir as demais opções. As respostas públicas permanecem genéricas para contas inexistentes e métodos indisponíveis.

O comentário opcional de uma solicitação com aprovação tem limite de 300 caracteres Unicode, validado no servidor, e só é visível para revisores autorizados. Comentários não são incluídos em logs nem no texto de e-mails.

## Confirmação e conclusão

- O código por e-mail confirma o endereço atual apenas para o pedido em andamento. A mensagem e o link não substituem outro método.
- O TOTP consome atomicamente o passo usado, com validação do fator ativo e proteção contra repetição.
- A chave de acesso é uma cerimônia WebAuthn vinculada à solicitação, à conta, à origem e ao RP ID corretos, com verificação do usuário e desafio de uso único.
- O código de reserva é de uso único e consumido atomicamente. Ele só é aceito como parte de um dos pares acima.
- A aprovação exige outro ADMIN elegível, distinto da pessoa que está recuperando a conta, com privilégio administrativo independente ainda ativo. A elegibilidade é revalidada na aprovação.
- O par completo deve estar comprovado antes da redefinição da senha. Quando a seleção não comprovou o e-mail atual, a pessoa também precisa verificar um novo endereço antes de concluir a troca.
- A redefinição, o consumo do pedido, a invalidação das sessões, dispositivos lembrados, credenciais antigas e artefatos OIDC do titular ocorrem sob a transação de recuperação e geram auditoria sem segredos.

## Cobertura de segurança

Os testes devem cobrir os dez pares, rejeitar uma seleção única, três métodos, duplicatas e identificadores desconhecidos, impedir que um código de reserva sozinho conclua um pedido antigo, e verificar que aprovações só são oferecidas e aceitas quando há um ADMIN independente. Também devem preservar a proteção contra troca de origem ou função, prova de outra conta ou pedido, expiração, repetição de código, credenciais revogadas, troca de método após a primeira prova, autoaprovação e enumeração de conta ou de métodos cadastrados.
