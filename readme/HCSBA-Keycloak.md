# Build HCSBA para Keycloak

Este branch parte de `openmrs-module-oauth2login` 1.5.0 y añade validación estricta para cuentas técnicas: allowlist RSA, firma JWKS con refresco/rotación, `iss`, `aud`/`azp`, `typ`, `sub`, `exp`, `nbf` y clock skew. Un encabezado Basic nunca se interpreta como Bearer.

La línea base HCSBA compila y ejecuta la suite completa contra OpenMRS Platform 2.5.12. El build fija Servlet API 3.1, EL para las pruebas de contexto y el proveedor JUnit 4 requerido por los tests PowerMock heredados. `build-oauth2-module.ps1 -Clean` produce el OMOD y el SBOM CycloneDX; `-Audit` sigue siendo una compuerta obligatoria y requiere `NVD_API_KEY`.

La configuración HCSBA debe activar:

```properties
openmrs.mapping.user.username=preferred_username
openmrs.mapping.user.systemId=openmrs_system_id
openmrs.mapping.user.roles=openmrs_roles
openmrs.mapping.user.provider=openmrs_provider
openmrs.mapping.user.username.serviceAccount=azp
jwt.requireStrictValidation=true
jwt.expectedIssuer=https://sso-dev.hcsba.local/realms/hcsba
jwt.expectedAudience=openmrs
jwt.expectedTokenType=Bearer
jwt.allowedClockSkewSeconds=30
jwt.jwksRefreshSeconds=300
```

No configure `publicKey` ni `publicKeyFilename`: `keysUrl` debe apuntar al endpoint JWKS para soportar rotación. El template completo y su render seguro viven en `bahmni-docker-HCSBA/bahmni-standard/keycloak/openmrs`.

El módulo desactiva Basic Auth globalmente al arrancar. No debe instalarse hasta que cada consumidor técnico use Bearer y haya pasado su smoke test.

La propiedad global `oauth2login.redirectUriAfterLogin=/bahmni/login` apunta a una aplicación
hermana del contexto `/openmrs`. El build HCSBA crea un `RedirectView` relativo a la raíz del
servidor; no debe usarse el prefijo de vista `redirect:`, porque Spring produciría
`/openmrs/bahmni/login` y respondería 404.
