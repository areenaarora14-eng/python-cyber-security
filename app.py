from flask import Flask, render_template, request
from core import analyze_log, scan_ports, analyze_packet_file, threat_intel

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None

    if request.method == 'POST':
        action = request.form.get('action')

        try:
            if action == 'log':
                file = request.files.get('logfile')
                if file and file.filename:
                    result = analyze_log(file)

            elif action == 'packet':
                file = request.files.get('packetfile')
                if file and file.filename:
                    result = analyze_packet_file(file)

            elif action == 'scan':
                ip = request.form.get('ip')
                if ip:
                    result = scan_ports(ip)

            elif action == 'threat':
                url = request.form.get('url')
                if url:
                    result = threat_intel(url)

        except Exception as e:
            result = {"type": "error", "message": str(e)}

    return render_template('index.html', result=result)


if __name__ == '__main__':
    app.run(debug=True)