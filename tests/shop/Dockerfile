# The practice shop. Built with no network, so it must not download anything.
FROM node:24-slim
WORKDIR /app
COPY server.js ./
USER node
ENV PORT=3000
CMD ["node", "server.js"]
