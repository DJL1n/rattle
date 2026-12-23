# cloud-secrets

Reads a secret, such as the password of a database, from the secret store of
a cloud, by its name and version. AWS Secrets Manager is the one cloud so
far; Google Cloud, Azure and Oracle Cloud are still to come
([#1425](https://github.com/openrattleorg/rattle/issues/1425)).

## Read this first

This is plain Rust, **tested and not proved**, and it has had **no outside
review**. It was **never run against the real service**: the tests use the
answers of its documentation, over a socket on the same machine.

```rust
let secrets = SecretsManager::new("eu-central-1", Keys::from_env()?, roots)?;
let password = secrets.get("prod/db", Version::Current)?;
connect(password.text().ok_or("not text")?);
```

`roots` are the certificates to trust, as for `client`. `Version::Id` reads
one version for good, `Version::Label` the one that has a label now, such as
`AWSPREVIOUS`.

## The properties it keeps

Tested in `src/tests.rs`, and in [`aws`](../aws/README.md) for what every
request has in common:

- a secret, a key or a session token is never in `Debug` output or in an
  error, also when the answer that holds it cannot be read. `Secret` has no
  `Display`. An error has the service's word for it (such as
  `ThrottlingException`), never its message;
- requests go out over https, or over plain http to this machine only;
- each is signed with Signature Version 4, with its body and the session
  token;
- asked for one version by its id, any other version in the answer is an error;
- an answer has at most 512 KiB, enough for the longest secret (64 KiB).

## Limits

- One request for each `get`, and nothing is kept: read a secret when the app
  starts, and again when a login with it fails. There is no second try after
  `ThrottlingException`.
- Keys come from the caller or from `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, as on AWS Lambda. The
  addresses where a container or a virtual machine gets its keys are not
  asked, and temporary keys are not renewed.
- The memory that held a secret is not wiped.
- It only reads: no list, no change, no rotation.
