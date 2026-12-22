# Ask Umar

A self-hosted chat app with accounts and saved chat history. Built with Llama.

## Run

    docker compose up -d --build

The first start downloads the language model, which takes a few minutes.
Then open http://SERVER-IP:3001 and create an account.

## Parts

- web: the chat page, served by nginx
- backend: Python server for logins, chat history and talking to Ollama
- ollama: runs the language model
- model: one-time job that downloads the model into Ollama
