# R.O.S.E. (Raspberry Operated Speech Engine)

A voice assistant that runs a local LLM on a Raspberry Pi 5. Say "hey rose," ask a question out loud, and R.O.S.E. answers by voice. Built as a hands free cybersecurity study buddy: it explains concepts like CVEs, network hardening, and tools such as nmap and Wireshark.

## How it works

```
Bluetooth mic → speech to text → command router → local LLM (Ollama) → text to speech → speaker
```

1. **Listen.** `voice.py` auto detects a Bluetooth microphone, switches the headset into HSP/HFP mode through PulseAudio so the mic actually works, calibrates for room noise, and transcribes speech with the SpeechRecognition library.
2. **Route.** `main.py` handles simple commands (time, date, greetings, clear history, exit) directly, and sends everything else to the model.
3. **Think.** `ollama.py` runs the model fully on device through Ollama, with a system prompt that keeps answers short enough to be spoken and focused on security topics. It keeps a rolling window of recent exchanges so follow up questions have context.
4. **Speak.** Responses are read aloud with pyttsx3 and eSpeak.

## Engineering decisions

- **Model size vs. stability.** I started with phi3:mini (3.8 GB), and it crashed the Pi under memory pressure. Switching to qwen2.5:0.5b (397 MB) made it stable while still giving useful short answers.
- **Bounded memory.** Conversation history is capped so prompts stay small and response time stays predictable on limited hardware.
- **Fails soft.** If Ollama or the model isn't installed, R.O.S.E. tells you and keeps running in basic command mode instead of crashing.

## Tech

Python, Ollama (qwen2.5:0.5b), SpeechRecognition, PyAudio, pyttsx3/eSpeak, PulseAudio, Raspberry Pi 5

## Run it

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:0.5b
sudo apt-get install espeak pulseaudio-utils portaudio19-dev
pip install -r requirements.txt
python3 main.py
```

## Limitations and next steps

- Speech to text currently uses an online recognizer; moving to an offline model (Vosk or Whisper.cpp) would make the whole pipeline work without internet.
- Add a true wake word detector instead of matching on transcribed text.
- Add tests for the command router.
