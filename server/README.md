# SkillConnect Render backend

This folder contains the first backend migration foundation for SkillConnect.

## Render Web Service settings

- Repository: `fgene290/skillconnect-global`
- Branch: `main`
- Root Directory: `server`
- Runtime: Node
- Build Command: `npm install`
- Start Command: `npm start`

## Environment variables

Add these in the Render Web Service environment settings. Never commit secret values to GitHub.

- `DATABASE_URL`: the **Internal Database URL** from the Render PostgreSQL database.
- `JWT_SECRET`: a newly generated random secret with at least 32 characters.
- `FRONTEND_ORIGIN`: `https://fgene290.github.io`
- `NODE_ENV`: `production`

## Initialize the database

After the web service and database exist, open the PostgreSQL database's SQL interface and run the contents of `schema.sql` from this folder.

## Initial API routes

- `GET /health`
- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/profile`
- `PUT /api/profile`
- `GET /api/services`
- `POST /api/services`
- `GET /api/my/services`

This is the migration foundation, not a complete replacement for every Supabase feature yet. Orders, messaging, reviews, favorites, notifications, payment processing, file storage, password reset/email verification and AI integration still need their API routes and integration work. Existing Supabase users and data have not been imported. Keep Supabase active until migration and verification are complete.
