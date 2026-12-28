# Audio upload site

Public upload page: `/`   Your review page: `/review` (login at `/login`)

## Try it on your computer
You need Python 3.10+. Open a terminal in this folder:

    pip install -r requirements.txt
    python make_password.py

It prints two lines. Set them, plus LOCAL=1, then start the site.

Mac / Linux (keep the single quotes, the hash contains $ signs):

    export ADMIN_PASSWORD_HASH='paste-here'
    export SECRET_KEY='paste-here'
    export LOCAL=1
    python app.py

Windows PowerShell:

    $env:ADMIN_PASSWORD_HASH='paste-here'
    $env:SECRET_KEY='paste-here'
    $env:LOCAL='1'
    python app.py

Open http://127.0.0.1:5000

## Putting it online
- Use a host that runs Python and keeps files after a restart, or uploads will vanish.
- Add ADMIN_PASSWORD_HASH and SECRET_KEY in the host's private settings.
- Do NOT set LOCAL online. The site must use https://.
- Start it with the host's production server (WSGI, app object `app`), not `python app.py`.
- Never share or upload to GitHub your two secret values or the `data` folder.

## Limits (change at the top of app.py)
100 MB per file, about 2 GB total. Allowed: mp3, wav, m4a, flac, ogg, aac.

## What it does not do
It checks file extensions, not contents, and does not virus-scan.
There is no spam protection on uploads beyond the size limits.
Anyone can trigger the 15-minute login lockout by guessing wrong 10 times.
