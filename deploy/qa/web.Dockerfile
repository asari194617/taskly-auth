FROM scratch AS emulator
ARG TARGETARCH
# Update this version and both SHA-256 digests below together.
ADD --chmod=0444 https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/aws-emulator_1.0.1207-1_${TARGETARCH}.deb /aws-emulator.deb

FROM node:26.15.0-bookworm AS build
WORKDIR /app
RUN chown node:node /app
USER node
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci
COPY --chown=node:node . .
ARG QA_ORIGIN
ARG QA_REVISION
ARG QA_SENTRY_DSN
ENV VITE_AUTH_API_URL=$QA_ORIGIN
ENV VITE_TASKLY_LOGIN_URL=${QA_ORIGIN}/qa/start
ENV VITE_SENTRY_DSN=$QA_SENTRY_DSN
ENV VITE_SENTRY_ENVIRONMENT=qa
ENV VITE_SENTRY_RELEASE=taskly-auth-ui@${QA_REVISION}
RUN npm run build:qa && grep -Fql "$QA_ORIGIN/qa/start" dist/assets/*.js
ARG TARGETARCH
RUN --network=none --mount=from=emulator,source=/aws-emulator.deb,target=/tmp/aws-emulator.deb \
    case "$TARGETARCH" in \
      amd64) sha256=ad1513d0c14dce0b653026cc5a1629d9266c2ca9ad1b19e1deb2e5ec16c25d80 ;; \
      arm64) sha256=736c497d7f844da2e997125a1bea71f4892f6c6bb791b6c4754fc305b96a44f7 ;; \
      *) printf 'Unsupported AWS Emulator architecture: %s\n' "$TARGETARCH" >&2; exit 1 ;; \
    esac \
    && printf '%s  %s\n' "$sha256" /tmp/aws-emulator.deb | sha256sum -c - \
    && sh scripts/publish-qa.sh

FROM nginx:alpine
COPY --from=build /app/published/ /usr/share/nginx/html/
