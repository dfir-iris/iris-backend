# DFIR-IRIS v3 beta Helm chart

This experimental chart targets `v3.0.0-beta.1` and deploys the backend,
Celery worker, SvelteKit frontend, nginx and RabbitMQ. Use a dedicated namespace
for each release because the services use the fixed names from the Compose
stack. The backend runs with one replica and the Recreate strategy so only one
pod can initialize or migrate the database at a time.

## Prerequisites

- A PostgreSQL 18 instance reachable through a Service named `db` on port 5432
  with the `iris_db` database. The example uses the IRIS database image.
- A ReadWriteMany PVC named `iris-shared` for files shared by the backend and
  worker. Set `storageClassName` in the example PVC if the cluster default
  cannot provision ReadWriteMany volumes.
- A TLS certificate and key for the configured hostname.
- Traefik with the `IngressRouteTCP` CRD if enabling TLS passthrough ingress.

## Install

Run these commands from `deploy/kubernetes`. Prepare local environment files
with your own credentials. Use the same PostgreSQL credentials in both files.
Set the application file's `POSTGRES_USER` to `postgres` when using the database
example.

| Local file | Required keys with the examples |
| --- | --- |
| `db.env` | `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_USER`, `POSTGRES_ADMIN_PASSWORD` |
| `iris.env` | `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_USER`, `POSTGRES_ADMIN_PASSWORD`, `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT`, `RABBITMQ_DEFAULT_USER`, `RABBITMQ_DEFAULT_PASS`, `CELERY_BROKER` |

Set `CELERY_BROKER` to the AMQP URL for the configured RabbitMQ credentials and
`rabbitmq:5672`. URL-encode credentials used in the URL. See the upstream
[environment template](https://github.com/dfir-iris/iris-web/blob/v3.0.0-beta.1/.env.example)
for additional IRIS settings.

```sh
kubectl create namespace iris
kubectl -n iris create secret generic iris-db-bootstrap --from-env-file=db.env
kubectl -n iris create secret generic iris-secrets --from-env-file=iris.env
kubectl -n iris create secret tls iris-external-tls --cert=tls.crt --key=tls.key
kubectl -n iris apply -f examples-v3
helm upgrade --install iris ./charts-v3 -n iris --set hostname=iris.example.com \
  --wait --timeout 15m
```

Set `ingress.enabled=true` to create a TLS passthrough route. The route uses
`hostname` unless `ingress.hostnames` is set. Without Traefik, you can forward
the nginx service with `kubectl -n iris port-forward svc/nginx 8443:443`.

## Beta image patches

The chart mounts two files into the pinned backend image. The Alembic patch
uses explicit SQL for the partial index in revision `d1a6b3c7e908`. The Celery
worker configuration skips app-only initialization when `IRIS_WORKER` is set.
Review both patches against the target image before updating the chart's app
version.
