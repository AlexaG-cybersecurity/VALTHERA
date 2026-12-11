
FROM node:24-bookworm-slim

WORKDIR /app

COPY backend/package*.json ./backend/

RUN cd backend && npm ci --omit=dev

COPY . .

WORKDIR /app/backend

ENV NODE_ENV=production

EXPOSE 3000

CMD ["sh", "-c", "node services/cloud-init.js && node services/cloud-demo.js && exec node server.js"]
