# rehearsal-realm
This is an exported realm from keycloak.

## Users and Roles

| user               | pass   | roles                                   |
|--------------------|--------|-----------------------------------------|
| reader@example.com | reader | read                                    |
| writer@example.com | writer | write                                   |
| admin@example.com  | admin  | ENTERPRISE-GUI/ADMIN_ALL, camunda-admin |

The realm, its users, passwords and client secrets exist only for the tests. The export holds no
signing keys: Keycloak generates them when it imports the realm.

## Obtain Access Token

| Name                     | Value                            |
|--------------------------|----------------------------------|
| Basic Auth client_id     | backend_clients                  |
| Basic Auth client_secret | backend-clients-test-secret      |
| grant_type               | password                         |
| scope                    | openid                           |

## Sample Curl
curl --location 'http://localhost:8000/realms/rehearsal-realm/protocol/openid-connect/token' \
--header 'Content-Type: application/x-www-form-urlencoded' \
--header 'Authorization: Basic YmFja2VuZF9jbGllbnRzOmJhY2tlbmQtY2xpZW50cy10ZXN0LXNlY3JldA==' \
--data-urlencode 'grant_type=password' \
--data-urlencode 'scope=openid' \
--data-urlencode 'username=reader@example.com' \
--data-urlencode 'password=reader'