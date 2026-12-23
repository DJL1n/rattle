# cloud-secrets

Reads a secret, such as the password of a database, from the secret store of
a cloud, by its name and version: AWS Secrets Manager (`aws`) or Google Cloud
Secret Manager (`google`). Azure and Oracle Cloud are still to come
([#1425](https://github.com/openrattleorg/rattle/issues/1425)).

## Read this first

This is plain Rust, **tested and not proved**, and it has had **no outside
review**. It was **never run against a real service**: the tests use answers
in the form of the documentation, over a socket on the same machine.

```rust
let secrets = SecretsManager::new("eu-central-1", Keys::from_env()?, roots)?;
let password = secrets.get("prod/db", Version::Current)?;
connect(password.text().ok_or("not text")?);
```

`roots` are the certificates to trust, as for `client`. `Version::Id` reads
one version for good, `Version::Label` the one that has a label now, such as
`AWSPREVIOUS`.

On Google Cloud, with the account that the server runs as:

```rust
let tokens = Arc::new(Tokens::of_this_machine());
let secrets = SecretManager::new("my-project", tokens, roots)?;
let password = secrets.get("db_password", Version::Id("7"))?;
```

Elsewhere, `Tokens::of_key_file_for(&text, google::SCOPE, Some(roots))` takes the
key file of a service account
([`google-storage`](../google-storage/README.md#tokens) says more on tokens). A
version is a number there and a label is its alias. `Version::Current` is the
version that was made last, also if it was turned off since: then the answer is
`Error::Service(400, "FAILED_PRECONDITION")`.

## The properties it keeps

Tested in `src/tests.rs`, and in [`aws`](../aws/README.md) for what every
request has in common:

- a secret, a key, a session token or an access token is never in `Debug` output or in an
  error, also when the answer that holds it cannot be read. `Secret` has no
  `Display`. An error has the service's word for it (such as
  `ThrottlingException`), never its message;
- requests go out over https, or over plain http to this machine only;
- on AWS, each is signed with Signature Version 4, with its body and the session
  token;
- on Google Cloud, each has the token of the account. If the service refuses it,
  the request goes out once more with a new one;
- asked for one version by its id, any other version in the answer is an error. On
  Google Cloud so is another secret, and a value that does not fit its checksum;
- on Google Cloud, a name that could reach another address is not sent;
- an answer has at most 512 KiB, or 128 KiB from Google Cloud, enough for the longest secret (64 KiB).

## Limits

- One request for each `get`, and nothing is kept: read a secret when the app
  starts, and again when a login with it fails. There is no second try after
  `ThrottlingException`.
- On AWS, keys come from the caller or from `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, as on AWS Lambda. The
  addresses where a container or a virtual machine gets its keys are not
  asked, and temporary keys are not renewed.
- On Google Cloud, no secrets that are kept in one region only, and no projects
  whose id has a domain in it (use the number). The service takes only tokens
  that are good for the whole cloud (`google::SCOPE`), so give the account the
  role to read the secrets it needs and no more.
- The memory that held a secret is not wiped.
- It only reads: no list, no change, no rotation.
