FROM node:26.14.0-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
EXPOSE 3068
CMD ["npm", "run", "dev"]
