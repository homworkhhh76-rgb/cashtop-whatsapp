FROM node:22-bookworm-slim
WORKDIR /app
COPY package.json server.js index.html ./
ENV NODE_ENV=production
ENV DATA_DIR=/data
RUN mkdir /data && chown -R node:node /data /app
ENV DROP_PRIVILEGES=1
CMD ["node","server.js"]
