FROM node:26.14.0-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG QA_ORIGIN
ENV VITE_AUTH_API_URL=$QA_ORIGIN
ENV VITE_TASKLY_LOGIN_URL=${QA_ORIGIN}/qa/start
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist/ /usr/share/nginx/html/
