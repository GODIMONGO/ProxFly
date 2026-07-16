# ProxFly Control Plane — образ API/воркера (один образ, разные команды)
FROM node:22-slim

WORKDIR /app
# Только pg нужен как зависимость в проде (SQLite — встроенный, для dev)
RUN npm install pg@8 --no-save --omit=dev || npm install pg@8

COPY server ./server
COPY db ./db
COPY package.json ./

ENV NODE_ENV=production
# По умолчанию — API; воркер переопределяет command в compose
CMD ["node", "server/index.js"]
