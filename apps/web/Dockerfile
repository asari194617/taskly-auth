FROM node:26.15.1-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
EXPOSE 3068
CMD ["npm", "run", "dev"]
