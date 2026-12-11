FROM scratch AS emulator
ARG TARGETARCH
ADD --chmod=0444 https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator_${TARGETARCH}.deb /aws-emulator.deb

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
RUN --network=none --mount=from=emulator,source=/aws-emulator.deb,target=/tmp/aws-emulator.deb \
    sh scripts/publish-qa.sh

FROM nginx:alpine
COPY --from=build /app/published/ /usr/share/nginx/html/
