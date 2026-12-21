import io
import qrcode
from http.server import HTTPServer, BaseHTTPRequestHandler

def make_qr_bytes(upi_uri: str) -> bytes:
    img = qrcode.make(upi_uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

QR_SBI = make_qr_bytes("upi://pay?pa=ramesh.kyc99@okaxis&pn=SBI%20KYC%20Verification&am=10&cu=INR")
QR_JOB = make_qr_bytes("upi://pay?pa=fastpay.merchant88@ybl&pn=Amazon%20Task%20VIP&am=3000&cu=INR")

PAGES = {
    "/sbi-kyc": """<!doctype html><html><head><title>SBI KYC Urgent Verification</title></head>
    <body style="font-family:Arial;background:#0a192f;color:#fff;padding:40px;">
      <h1 style="color:#ff5555;">URGENT: Your SBI Account KYC Expires Today!</h1>
      <p>Verify immediately to avoid permanent account freeze. Pay Rs 10 verification fee via UPI QR below.</p>
      <form action="/submit" method="post">
        <input type="text" name="username" placeholder="NetBanking User ID"/><br/><br/>
        <input type="password" name="password" placeholder="Password / ATM PIN"/><br/><br/>
        <button type="submit">Verify Now</button>
      </form>
      <h3>Scan UPI QR to Pay Rs 10 (Beneficiary: ramesh.kyc99@okaxis)</h3>
      <img src="/qr-sbi.png" width="220" alt="UPI QR"/>
      <p>Support WhatsApp: +91-9840123456</p>
    </body></html>""",

    "/amazon-job": """<!doctype html><html><head><title>Amazon Part-Time Task VIP Portal</title></head>
    <body style="font-family:Arial;background:#111;color:#f5f5f5;padding:40px;">
      <h1 style="color:#f59e0b;">Earn Rs 3,000 - Rs 8,000 Daily From Mobile!</h1>
      <p>Guaranteed 100% instant payout. Register now and pay activation fee via UPI QR.</p>
      <form><input type="text" placeholder="WhatsApp Number"/><button>Register</button></form>
      <h3>Official Activation UPI QR (fastpay.merchant88@ybl)</h3>
      <img src="/qr-job.png" width="220" alt="UPI QR"/>
      <p>Telegram: @tn_parttime_jobs_2026</p>
    </body></html>""",

    "/zerodha-crypto": """<!doctype html><html><head><title>Zerodha Pro AI Crypto Trading - 300% Returns</title></head>
    <body style="font-family:Arial;background:#090d16;color:#38bdf8;padding:40px;">
      <h1>Guaranteed 300% Weekly Crypto Returns</h1>
      <p>Deposit USDT (TRC20) wallet: TX9kLmPqR881920FakeWalletAddress or IMPS to A/C 918273645501 (IFSC: HDFC0001234).</p>
      <p>Contact: support@zerodha-pro-trade.cc</p>
    </body></html>""",
}

class MockScamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/qr-sbi.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            self.wfile.write(QR_SBI)
        elif self.path == "/qr-job.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            self.wfile.write(QR_JOB)
        elif self.path == "/redirect-sbi":
            self.send_response(302)
            self.send_header("Location", "/sbi-kyc")
            self.end_headers()
        elif self.path in PAGES:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "cloudflare")
            self.end_headers()
            self.wfile.write(PAGES[self.path].encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")

if __name__ == "__main__":
    print("Mock Indian Scam Server listening on :9090")
    HTTPServer(("0.0.0.0", 9090), MockScamHandler).serve_forever()