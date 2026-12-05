# AHMED AI — Gemini Learning Platform

AHMED AI is a bilingual Arabic/English learning platform designed to help people study and understand topics more easily.

## Features
- Secure registration and login
- SQLite database for user accounts, chats, messages, and private PDF uploads
- Google Gemini API integration (server-side only)
- AI tutor with persistent conversation history
- PDF upload, summarization, quiz generation, and flashcard generation
- Admin dashboard and plan controls
- Arabic/English language switch
- Dark/light theme
- Responsive desktop and mobile UI
- Per-user and platform-wide daily AI usage limits
- File validation and request rate limits

## Requirements
- Node.js 20+
- A Google Gemini API key
- A persistent disk for the `data/` directory when deploying

## Local setup
1. Extract the ZIP.
2. Copy `.env.example` to `.env`.
3. Set `GEMINI_API_KEY` to your key from Google AI Studio.
4. Set `JWT_SECRET` to a long random secret (32+ characters).
5. Optionally set `ADMIN_EMAIL` to the email that should become admin.
6. Run:

```bash
npm install
npm start
```

Open `http://localhost:3000`.

## Gemini integration
The server calls Google's `generateContent` REST endpoint. The key is read only from the server environment and is never sent to the browser. The default model is `gemini-3.5-flash-lite`; change `GEMINI_MODEL` if you want to use another model enabled for your Google AI Studio project.

PDF files are stored in the app's private SQLite database on the persistent disk. When a user requests a summary, quiz, or flashcards, the server sends that PDF to Gemini as inline PDF data. The default upload limit is 14 MB to keep requests within a conservative inline-payload size. Users can delete their uploaded files from the app.

When upgrading an existing AHMED AI database from the old OpenAI starter, user accounts and chat history are preserved. Old OpenAI-hosted PDF references cannot be reused with Gemini; users must delete those old file entries and upload the PDFs again.

**Privacy note:** PDF content and prompts are sent to Google Gemini for processing. Tell users this clearly in your privacy notice before opening the site to the public. Do not upload confidential documents or ask users to submit passwords, identity documents, or other sensitive personal information.

## Admin setup
Set `ADMIN_EMAIL` before creating the matching account. Register with that exact email. The account is assigned the `admin` role. If you change the environment variable later, existing role assignments are not automatically changed.

## Deployment on Render
- Create a Web Service or use the included Blueprint.
- Connect the GitHub repository.
- Keep the included persistent disk mounted at `/opt/render/project/src/data`.
- Add `GEMINI_API_KEY` in Render Environment. Never commit the real key to GitHub.
- Set `JWT_SECRET` to a strong random value (the Blueprint can generate one).
- Set `ADMIN_EMAIL` before creating the admin account.
- Use HTTPS in production.
- Back up `data/ahmed-ai.sqlite`.

The included Render configuration uses a paid Starter service with a persistent disk. A persistent disk is needed because user accounts, chat history, and uploaded PDFs are stored in SQLite. Without persistent storage, that data can be lost when the service is restarted or redeployed.

## Public launch safeguards
The default limits are 25 AI actions per account per day and 250 AI actions across the whole platform per day. These limits are configurable with `MAX_DAILY_AI_REQUESTS` and `MAX_GLOBAL_DAILY_AI_REQUESTS`. Start conservatively, monitor your Gemini usage, and raise the limits only when you know your API quota and budget can support more visitors.

The API key is private server configuration. Never place it in `public/`, browser JavaScript, screenshots, or a public repository.

## Production checklist
This is a functional starter, not a substitute for a production security review. Before inviting the public:
- Add email verification and password reset.
- Add a clear privacy policy and terms of use.
- Add account deletion and a support/contact route.
- Configure automated backups and data-retention rules.
- Monitor API usage, errors, abuse, and storage.
- Review applicable privacy and data-protection requirements.
- Add a payment provider before offering paid subscriptions.

## Subscription status
The database supports `free` and `pro` plan labels, and the admin can assign plans. No payment processing is enabled. Do not advertise paid subscriptions as purchasable until a payment provider is integrated.
