import threading
import webbrowser
import uvicorn
from app.main import app


def _open_browser(url: str) -> None:
    webbrowser.open(url)


if __name__ == "__main__":
    host = "127.0.0.1"
    port = 8000
    url = f"http://{host}:{port}"
    threading.Timer(1.0, _open_browser, args=(url,)).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")