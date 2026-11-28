FROM node:22-alpine
WORKDIR /app
COPY package.json aegis.config.js ./
COPY src ./src
COPY functions ./functions
COPY respond ./respond
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
EXPOSE 8787
CMD ["node", "src/cli.js", "start"]
