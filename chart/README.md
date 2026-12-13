# gateway chart

The deploy artifact for the public front door. Argo pulls it from
`oci://ghcr.io/anywaye/charts/gateway` and installs it as release `gateway`;
there is no helm-from-CI step beside Argo. The chart is deliberately
application-agnostic — which hostnames it serves is an operator decision, not
a value baked into a template.

## Values that matter

| Value | Effect |
| ----- | ------ |
| `image.repository`, `image.digest`, `image.tag` | Published image. A digest, when set, wins over the tag so a rebuild is a textual diff Argo rolls. |
| `replicaCount` | Replicas; safe above one because the counter store is shared Redis. |
| `service.port` | Container and Service port (must match `env.PORT`). |
| `ingress.enabled`, `ingress.className` | Render the Ingress(es) and their class (`traefik` by default). |
| `ingress.host`, `ingress.hostname` | Legacy single host. `hostname` wins over `host`. Used only when `hosts` is empty. |
| `ingress.hosts` | List of hosts to serve; one Ingress per entry. Takes precedence over the single-host settings. |
| `ingress.clusterIssuer`, `ingress.annotations` | cert-manager issuer annotation and operator annotations, applied to every Ingress. An explicit `cert-manager.io/cluster-issuer` in `annotations` wins over `clusterIssuer`. |
| `ingress.tls.enabled`, `ingress.tls.secretName` | TLS on/off, and the secret used by the legacy single host. |
| `env`, `secrets.*`, `resources`, `probes.*` | ConfigMap data, required secret references, limits, `/healthz` and `/readyz`. |

## Multiple public hostnames

Set `ingress.hosts`. Each entry is either a host string:

```yaml
ingress:
  hosts:
    - api.example.com
    - www.example.org
```

or a map that can name its own TLS secret:

```yaml
ingress:
  hosts:
    - host: api.example.com
      tlsSecretName: api-example-com-tls
    - host: www.example.org
```

Each entry renders one `networking.k8s.io/v1` Ingress with:

- a unique name — `<release>-<host with non-alphanumerics folded to dashes>`,
  truncated to 63 characters (the legacy single-host Ingress keeps the plain
  release name);
- one rule for that host serving path `/` with `pathType: Prefix`, backed by
  this chart's Service on `service.port`;
- `spec.ingressClassName` from `ingress.className`;
- the `cert-manager.io/cluster-issuer` annotation from `ingress.clusterIssuer`
  (omitted when empty), plus every entry of `ingress.annotations`;
- a `spec.tls` entry for that host when `ingress.tls.enabled` is true.

`ingress.host`, `ingress.hostname` and `ingress.tls.secretName` apply only to
the legacy path; when `hosts` is non-empty they are ignored, and a host list
needs no legacy `host` at all. A `hosts` entry with an empty `host`, or a
legacy ingress with no host, is refused at render time — an empty host is a
catch-all rule that would take traffic meant for other Ingresses on the same
class.

### TLS secret naming

cert-manager fills one secret per host from `ingress.clusterIssuer`. When an
entry has no `tlsSecretName`, the name is derived from the host: lowercase it,
fold each run of non-alphanumeric characters to a dash, trim the ends and
append `-tls`. That is the same `-tls` shape as the legacy default
`ingress.tls.secretName: gateway-tls`:

| Host | Derived secret |
| ---- | -------------- |
| `api.example.com` (in `hosts`) | `api-example-com-tls` |
| `www.example.org` (in `hosts`) | `www-example-org-tls` |
| legacy `host: api.anywaye.com` | `gateway-tls` (`ingress.tls.secretName`) |

Set `tlsSecretName` explicitly to keep an existing secret, or when a host's
derived name would collide with one already on the box. Two Ingresses must
never share a secret name: cert-manager would rewrite its SANs for whichever
Ingress it reconciled last and leave the other host without a certificate.

## Verifying a change

```sh
./bin/chart-test          # renders committed and overridden values, then helm lint
helm lint chart
helm template gateway chart
```

`bin/chart-test` finds the chart at `chart/` (or `charts/gateway/` in the
published layout) and asserts both the legacy single-host render and the
multi-host render, including the derived and explicit secret names.
