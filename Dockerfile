FROM node:26-bookworm-slim AS build
WORKDIR /app
COPY frontend/package*.json frontend/
COPY backend/package*.json backend/
RUN npm --prefix frontend ci && npm --prefix backend ci
COPY frontend/ frontend/
COPY backend/src/ backend/src/
COPY backend/tsconfig.json backend/
RUN npm --prefix frontend run build && cd backend && npx --no-install tsc

FROM node:26-bookworm-slim
WORKDIR /app/backend
ENV NODE_ENV=production BIND_HOST=0.0.0.0
COPY backend/package*.json ./
RUN npm ci --omit=dev && mkdir -p data certs && chown node:node data
COPY --from=build /app/backend/dist ./dist
COPY --from=build /app/frontend/dist /app/frontend/dist
USER node
EXPOSE 8443
CMD ["node", "dist/index.js"]
