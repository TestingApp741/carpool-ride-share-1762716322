from flask import Flask, jsonify, send_from_directory, request
from pathlib import Path
import os
import sys
import argparse
import random
import socket

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# Configure JSON responses to ensure consistent content type and charset
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = True
app.config['JSON_SORT_KEYS'] = False


@app.route("/")
def serve_smoke_test():
    """
    Serve the smoke-test HTML file to verify UI rendering without static folder dependencies.
    """
    base_dir = Path(__file__).resolve().parent
    filename = "test_index.html"
    file_path = base_dir / filename
    if not file_path.is_file():
        return (
            "<h1>Smoke test file not found</h1>"
            "<p>Please ensure <code>test_index.html</code> exists in the application directory.</p>",
            404,
        )
    return send_from_directory(base_dir, filename)


@app.route("/api/health", methods=["GET"])
def health_check():
    """
    Health check endpoint for automated monitoring.
    Returns a simple JSON indicating the service is operational.
    """
    return jsonify({"status": "ok"}), 200


def find_free_port():
    """
    Find a free port on localhost by binding to port 0.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def parse_cli_args():
    """
    Parse command line arguments for host and port.
    """
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Host IP address to listen on (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port number to listen on (default: env PREVIEW_SERVER_PORT or PORT or random free port)",
    )
    args = parser.parse_args()
    return args.host, args.port


if __name__ == "__main__":
    host_arg, port_arg = parse_cli_args()

    # Determine port precedence: CLI arg > PREVIEW_SERVER_PORT > PORT > random free port
    port_env = os.getenv("PREVIEW_SERVER_PORT") or os.getenv("PORT")
    try:
        port_env = int(port_env) if port_env else None
    except ValueError:
        port_env = None

    port = port_arg or port_env or find_free_port()
    host = host_arg

    # Run the Flask app with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)