# Django REST Framework SSO

[![Build](https://github.com/namespace-ee/django-rest-framework-sso/actions/workflows/build.yml/badge.svg)](https://github.com/namespace-ee/django-rest-framework-sso/actions/workflows/build.yml)

Django REST Framework SSO is an extension to Django REST Framework that enables
Single sign-on in a microservice-oriented environment using the JWT standard.

Supports Python 3.11+ and Django 5.2, 6.0, 6.1.

This library provides two types of JWT tokens:

1. non-expiring session tokens for your primary login application (aka. "refresh tokens")
2. short-lived authorization tokens for accessing your other apps (these contain permissions given by the primary app)

The client is expected to first login to your primary login application by POSTing an username and password. The client will receive a permanent session token that will allow subsequent requests to the same server be authenticated. These tokens do not contain any permissions/authorization information and cannot be used for SSO into other apps.

Afterwards, the client is expected to obtain and keep updating authorization tokens using the session token. These secondary tokens are short-lived (15mins..1 hour) and contain the permissions that the user has at the time of issuance. These tokens are used to access other services, which then trust the permissions in the JWT payload for the lifetime of the token.

## Quick start

1. Add `rest_framework_sso` to your `INSTALLED_APPS` setting:

```python
INSTALLED_APPS = [
    ...
    'rest_framework_sso',
]
```

2. Include the session and authorization token URLs:

```python
from rest_framework_sso.views import obtain_session_token, obtain_authorization_token

urlpatterns = [
    ...
    path('session/', obtain_session_token),
    path('authorize/', obtain_authorization_token),
]
```

## Additional data in authorization tokens

For example, you may want to include an `account` field in your JWT authorization tokens,
so that `otherapp` will know about the user's permissions. To do this, you may need to override
the `ObtainAuthorizationTokenView` and `AuthorizationTokenSerializer`:

```python
class ObtainAuthorizationTokenView(rest_framework_sso.views.ObtainAuthorizationTokenView):
    """
    Returns a JSON Web Token that can be used for authenticated requests.
    """
    serializer_class = AuthorizationTokenSerializer


class AuthorizationTokenSerializer(serializers.Serializer):
    account = serializers.HyperlinkedRelatedField(
        queryset=Account.objects.all(),
        required=True,
        view_name='api:account-detail',
    )

    class Meta:
        fields = ['account']
```

Replace the authorization token view in your URL conf:

```python
urlpatterns = [
    path('authorize/', ObtainAuthorizationTokenView.as_view()),
    ...
]
```

Add the `account` keyword argument to the `create_authorization_payload` function:

```python
from rest_framework_sso import claims

def create_authorization_payload(*, session_token, user, account, **kwargs):
    return {
        claims.TOKEN: claims.TOKEN_AUTHORIZATION,
        claims.SESSION_ID: session_token.pk,
        claims.USER_ID: user.pk,
        claims.EMAIL: user.email,
        'account': account.pk,
    }
```

You will need to activate this function in the settings:

```python
REST_FRAMEWORK_SSO = {
    'CREATE_AUTHORIZATION_PAYLOAD': 'myapp.authentication.create_authorization_payload',
    ...
}
```

## JWT Authentication

In order to get-or-create User accounts automatically within your microservice apps,
you may need to write your custom JWT payload authentication function. It receives the
decoded `JWTCredentials` and returns the user together with the credentials to expose
in `request.auth`:

```python
from django.contrib.auth import get_user_model
from rest_framework_sso import claims

def authenticate_payload(*, credentials, request=None):
    payload = credentials.payload
    user_model = get_user_model()
    user, created = user_model.objects.get_or_create(
        service=payload.get(claims.ISSUER),
        external_id=payload.get(claims.USER_ID),
    )
    if not user.is_active:
        raise exceptions.AuthenticationFailed(_('User inactive or deleted.'))
    return user, credentials
```

A custom function that verifies the session itself should return `SessionTokenCredentials` for
session tokens and `AuthorizationTokenCredentials` for authorization tokens, so views can use
`request.auth.session_token`. `ObtainAuthorizationTokenView` only issues authorization tokens to
requests authenticated with `SessionTokenCredentials`:

```python
from rest_framework_sso.credentials import SessionTokenCredentials

return user, SessionTokenCredentials(header=credentials.header, payload=credentials.payload, session_token=session_token)
```

Enable `authenticate_payload` function in `REST_FRAMEWORK_SSO` settings:

```python
REST_FRAMEWORK_SSO = {
    'AUTHENTICATE_PAYLOAD': 'otherapp.authentication.authenticate_payload',
    ...
}
```

Before `AUTHENTICATE_PAYLOAD` is called, `JWTAuthentication` always runs `VALIDATE_PAYLOAD`,
which by default rejects tokens whose `token` claim is not `session` or `auth`, or that lack the
`sid` or `uid` claim. These checks keep running when you replace `DECODE_JWT_TOKEN` or
`AUTHENTICATE_PAYLOAD`. To change these rules, replace `VALIDATE_PAYLOAD` explicitly. A custom
validator rejects a token by raising `AuthenticationFailed`; its return value is ignored. For example,
a service with `VERIFY_SESSION_TOKEN` disabled that only accepts authorization tokens and does not
need the session ID:

```python
from rest_framework import exceptions
from rest_framework_sso import claims

def validate_payload(*, credentials):
    payload = credentials.payload
    if payload.get(claims.TOKEN) != claims.TOKEN_AUTHORIZATION:
        raise exceptions.AuthenticationFailed(_('Only authorization tokens are accepted.'))
    if not payload.get(claims.USER_ID):
        raise exceptions.AuthenticationFailed(_('User ID is missing.'))
```

Enable JWT authentication in the `REST_FRAMEWORK` settings:

```python
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'rest_framework_sso.authentication.JWTAuthentication',
        'rest_framework.authentication.SessionAuthentication',
        ...
    ),
    ...
}
```

Requests that have been successfully authenticated with `JWTAuthentication` carry a
`JWTCredentials` object in `request.auth`, with the following attributes:

- `header`: the JWT header the token was signed with (`alg`, `kid`, ...)
- `payload`: the verified JWT claims

When the session was verified against the database (`VERIFY_SESSION_TOKEN`, enabled by default),
`request.auth` is a `VerifiedSessionCredentials` subclass that also carries `session_token`, the
`SessionToken` the token belongs to: `SessionTokenCredentials` for session tokens and
`AuthorizationTokenCredentials` for authorization tokens. The two are siblings, so checking for one
never matches the other:

```python
from rest_framework_sso.credentials import VerifiedSessionCredentials

if isinstance(request.auth, VerifiedSessionCredentials):
    session_token = request.auth.session_token
```

With `VERIFY_SESSION_TOKEN` disabled, `request.auth` is a plain `JWTCredentials`; read the `token`
claim to tell token types apart.

Read claims through `request.auth.payload`. This data can be used in your API views/viewsets to
handle permissions, for example:

```python
from rest_framework_sso import claims

class UserViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = UserSerializer
    queryset = User.objects.none()

    def get_queryset(self):
        if not request.user.is_authenticated or not request.auth:
            return User.objects.none()
        return User.objects.filter(
            service=request.auth.payload.get(claims.ISSUER),
            external_id=request.auth.payload.get(claims.USER_ID),
        )
```

## Settings

Example settings for project that both issues and validates tokens for `myapp` and `otherapp`:

```python
REST_FRAMEWORK_SSO = {
    'CREATE_AUTHORIZATION_PAYLOAD': 'myapp.authentication.create_authorization_payload',
    'IDENTITY': 'myapp',
    'SESSION_AUDIENCE': ['myapp'],
    'AUTHORIZATION_AUDIENCE': ['myapp', 'otherapp'],
    'ACCEPTED_ISSUERS': ['myapp'],
    'KEY_STORE_ROOT': '/srv/myapp/keys',
    'PUBLIC_KEYS': {
        'myapp': ['myapp-20200410.pem', 'myapp-20180101.pem'],  # both private/public key in the same file
    },
    'PRIVATE_KEYS': {
        'myapp': ['myapp-20200410.pem', 'myapp-20180101.pem'],  # both private/public key in the same file
    },
}
```

Example settings for project that only accepts tokens signed by `myapp` public key for `otherapp`:

```python
REST_FRAMEWORK_SSO = {
    'AUTHENTICATE_PAYLOAD': 'otherapp.authentication.authenticate_payload',
    'VERIFY_SESSION_TOKEN': False,
    'IDENTITY': 'otherapp',
    'ACCEPTED_ISSUERS': ['myapp'],
    'KEY_STORE_ROOT': '/srv/otherapp/keys',
    'PUBLIC_KEYS': {
        'myapp': ['myapp-20200410.pem', 'myapp-20180101.pem'],  # only public keys in these files
    },
}
```

Full list of settings parameters with their defaults:

```python
REST_FRAMEWORK_SSO = {
    'CREATE_SESSION_PAYLOAD': 'rest_framework_sso.utils.create_session_payload',
    'CREATE_AUTHORIZATION_PAYLOAD': 'rest_framework_sso.utils.create_authorization_payload',
    'ENCODE_JWT_TOKEN': 'rest_framework_sso.utils.encode_jwt_token',
    'DECODE_JWT_TOKEN': 'rest_framework_sso.utils.decode_jwt_token',
    'VALIDATE_PAYLOAD': 'rest_framework_sso.utils.validate_payload',
    'AUTHENTICATE_PAYLOAD': 'rest_framework_sso.utils.authenticate_payload',
    'SESSION_TOKEN_QUERYSET': 'rest_framework_sso.querysets.SessionTokenQuerySet',

    'ENCODE_ALGORITHM': 'RS256',
    'DECODE_ALGORITHMS': None,
    'VERIFY_SIGNATURE': True,
    'VERIFY_EXPIRATION': True,
    'VERIFY_ISSUER': True,
    'VERIFY_AUDIENCE': True,
    'VERIFY_SESSION_TOKEN': True,
    'VERIFY_TOKEN_ISSUED_AT': True,
    'EXPIRATION_LEEWAY': 0,
    'SESSION_EXPIRATION': None,
    'AUTHORIZATION_EXPIRATION': datetime.timedelta(seconds=300),

    'IDENTITY': None,
    'SESSION_AUDIENCE': None,
    'AUTHORIZATION_AUDIENCE': None,
    'ACCEPTED_ISSUERS': None,
    'KEY_STORE_ROOT': None,
    'PUBLIC_KEYS': {},
    'PRIVATE_KEYS': {},

    'AUTHENTICATE_HEADER': 'JWT',
}
```

`VERIFY_TOKEN_ISSUED_AT` rejects session and authorization tokens issued before the session's `last_issued_at`, which
is updated each time `ObtainSessionTokenView` issues a token for that session. Logging in again with the same client ID
and user agent therefore supersedes the earlier tokens. It only applies when `VERIFY_SESSION_TOKEN` is enabled.

`SESSION_TOKEN_QUERYSET` sets the queryset class behind `SessionToken.objects`. Subclass
`rest_framework_sso.querysets.SessionTokenQuerySet`, which the package relies on, and keep the module free of model
imports at module level, since it is imported while the models load. The class is read once at startup, so
`override_settings` does not change it.

```python
from rest_framework_sso.querysets import SessionTokenQuerySet


class MySessionTokenQuerySet(SessionTokenQuerySet):
    def for_user(self, user):
        return self.filter(user=user)
```

## Upgrading from 0.8 to 1.0

There are no new database migrations. Review the following breaking changes before upgrading.

### `request.auth`

- `JWTCredentials` is no longer a mapping. Read claims through `payload`:

  ```python
  request.auth.get(claims.USER_ID)          # 0.8
  request.auth.payload.get(claims.USER_ID)  # 1.0
  ```

- `session_token` only exists on `VerifiedSessionCredentials` and its subclasses, instead of being `None` on
  unverified credentials. Check with `isinstance(request.auth, VerifiedSessionCredentials)` first.
- Credentials classes only accept keyword arguments, and raise `TypeError` for fields of the wrong type.

### Custom hooks

- All hooks are called with keyword arguments, so parameter names must match:

  | Setting | Called with |
  |---------|-------------|
  | `CREATE_SESSION_PAYLOAD` | `session_token`, `user` |
  | `CREATE_AUTHORIZATION_PAYLOAD` | `session_token`, `user`, and the validated serializer fields |
  | `ENCODE_JWT_TOKEN` | `payload` |
  | `DECODE_JWT_TOKEN` | `token` |
  | `VALIDATE_PAYLOAD` (new) | `credentials` |
  | `AUTHENTICATE_PAYLOAD` | `credentials`, `request` |

- The default implementations in `rest_framework_sso.utils` are keyword-only as well.
- `AUTHENTICATE_PAYLOAD` receives `credentials` instead of `payload`, and must return `(user, credentials)`.
  Returning only the user is no longer supported.
- `DECODE_JWT_TOKEN` must return `JWTCredentials`. Returning a plain payload dict is no longer supported.
- The `token`, `sid` and `uid` claim checks moved from `decode_jwt_token` to the new `VALIDATE_PAYLOAD` hook. They now
  also run when `DECODE_JWT_TOKEN` is customised; replace `VALIDATE_PAYLOAD` if your tokens lack these claims.
- `encode_jwt_token` no longer modifies the payload dict passed to it.
- The module-level hook aliases in `authentication`, `serializers` and `views` (e.g. `views.encode_jwt_token`) are
  removed. Use `rest_framework_sso.settings.api_settings` instead.

### Obtaining authorization tokens

`ObtainAuthorizationTokenView` only accepts requests authenticated with `SessionTokenCredentials` and responds with
HTTP 403 otherwise. Requests using an authorization token, Django session authentication, or `VERIFY_SESSION_TOKEN`
disabled can no longer obtain authorization tokens. A custom `AUTHENTICATE_PAYLOAD` must return
`SessionTokenCredentials` for session tokens to keep this view working.

### Client IP addresses

`SessionToken.ip_address` is recorded from `REMOTE_ADDR` only; `X-Forwarded-For` is ignored because clients can forge
it. Behind a reverse proxy, have your server or a middleware set `REMOTE_ADDR` from a trusted source, otherwise the
address of the proxy is recorded.

### Keys and configuration errors

- Loaded keys are cached by file name for the lifetime of the process. Rotate keys by adding a new file name, or restart
  the process after replacing a file.
- A configured key file without a usable key raises `rest_framework_sso.exceptions.KeyLoadError` (HTTP 500) instead of
  responding with HTTP 401.
- `encode_jwt_token` raises `ImproperlyConfigured` for missing settings and `ValueError` for an unknown token type,
  instead of `RuntimeError`.

## Generating RSA keys

You can use openssl to generate your public/private key pairs:

```bash
openssl genpkey -algorithm RSA -out private_key.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -pubout -in private_key.pem -out public_key.pem
cat private_key.pem public_key.pem > keys/myapp-20180101.pem
```
