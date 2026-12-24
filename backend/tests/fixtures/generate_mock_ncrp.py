import os
import pandas as pd
from datetime import datetime, timedelta

os.makedirs("datasets", exist_ok=True)

# 1. Synthetic Daily NCRP Complaints — Pure English, Pure Tamil, Pure Tanglish ONLY
ncrp_rows = [
    {
        "Acknowledgement_No": "NCRP2026TN00101",
        "State": "Tamil Nadu",
        "District": "Chennai",
        "Language": "Pure English",
        "Category": "Online Financial Fraud",
        "Crime_Additional_Information": (
            "I received a WhatsApp message from +91-9840123456 claiming my SBI KYC was blocked. "
            "They sent the link hxxps://sbi-kyc-verify[.]xyz/login and asked me to pay Rs 10 for verification "
            "via UPI to ramesh.kyc99@okaxis. Shortly after, Rs 45000 was debited from my account."
        ),
        "Suspect_Details": "Phone: 9840123456 | UPI: ramesh.kyc99@okaxis | Domain: sbi-kyc-verify.xyz"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00102",
        "State": "Tamil Nadu",
        "District": "Coimbatore",
        "Language": "Pure Tamil",
        "Category": "Job Fraud",
        "Crime_Additional_Information": (
            "டெலிகிராம் சேனல் @tn_parttime_jobs_2026 மூலம் தினமும் ரூ.3000 வருமானம் என்று சொன்னார்கள். "
            "http://amazon-task-vip.top என்ற இணையதளத்தில் பதிவு கட்டணம் செலுத்தச் சொல்லி "
            "ramesh.kyc99@okaxis மற்றும் fastpay.merchant88@ybl ஆகிய UPI ஐடிகளுக்கு மொத்தம் ரூ.28500 அனுப்பினேன். "
            "இப்போது அவர்கள் என்னை பிளாக் செய்துவிட்டார்கள்."
        ),
        "Suspect_Details": "Telegram: @tn_parttime_jobs_2026 | UPI: ramesh.kyc99@okaxis, fastpay.merchant88@ybl"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00103",
        "State": "Tamil Nadu",
        "District": "Madurai",
        "Language": "Pure Tanglish",
        "Category": "Loan App Fraud",
        "Crime_Additional_Information": (
            "Instagram la @quick_cash_tn_loan ad pathen. https://instant-loan-approve[.]in link open panni "
            "processing fee 4500 rs ramesh.kyc99@okaxis ku anupinen. Loan varala, call panna number block pannitanga."
        ),
        "Suspect_Details": "Instagram: @quick_cash_tn_loan | UPI: ramesh.kyc99@okaxis"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00104",
        "State": "Tamil Nadu",
        "District": "Chennai",
        "Language": "Pure English",
        "Category": "Investment Fraud",
        "Crime_Additional_Information": (
            "I was added to a WhatsApp group https://chat.whatsapp.com/FakeStockVIP999 promoting a trading portal "
            "hxxps://zerodha-pro-trade[.]cc promising 300% returns. They asked for a USDT transfer or IMPS to "
            "Account 918273645501 (IFSC: HDFC0001234)."
        ),
        "Suspect_Details": "Website: zerodha-pro-trade.cc | Bank: 918273645501 | Email: support@zerodha-pro-trade.cc"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00105",
        "State": "Tamil Nadu",
        "District": "Trichy",
        "Language": "Pure Tamil",
        "Category": "Customer Care Fraud",
        "Crime_Additional_Information": (
            "கூரியர் பணம் திரும்பப் பெற கூகுளில் தேடியபோது https://bluedart-refund-desk[.]site என்ற இணையதளமும் "
            "+91-8870112233 என்ற எண்ணும் கிடைத்தது. அவர்கள் வாட்ஸ்அப்பில் அனுப்பிய QR கோடை ஸ்கேன் செய்தவுடன் "
            "என் கணக்கிலிருந்து ரூ.19999 எடுக்கப்பட்டது."
        ),
        "Suspect_Details": "Phone: 8870112233 | URL: bluedart-refund-desk.site"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00106",
        "State": "Tamil Nadu",
        "District": "Salem",
        "Language": "Pure Tanglish",
        "Category": "Phishing",
        "Crime_Additional_Information": (
            "EB bill kattalana current cut pannuvom nu SMS vanthuchu. http://tangedco-bill-pay-dead999.xyz "
            "link click panni fastpay.merchant88@ybl ku 12000 rs anupinen. Ippo antha website open aagala, down aayiduchu."
        ),
        "Suspect_Details": "URL: tangedco-bill-pay-dead999.xyz (Offline test case) | UPI: fastpay.merchant88@ybl"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00107",
        "State": "Tamil Nadu",
        "District": "Chennai",
        "Language": "Pure Tamil",
        "Category": "Fake E-Commerce",
        "Crime_Additional_Information": (
            "பேஸ்புக் பக்கம் fb.com/mega-deals-chennai-99 மற்றும் https://flipkart-bigsale-offer[.]shop இணையதளத்தில் "
            "ரூ.9999-க்கு ஐபோன் 15 விளம்பரம் பார்த்து கிப்ட் கார்டு மற்றும் UPI மூலம் பணம் செலுத்தினேன். ஆனால் பொருள் வரவில்லை."
        ),
        "Suspect_Details": "FB: fb.com/mega-deals-chennai-99 | Site: flipkart-bigsale-offer.shop"
    },
    {
        "Acknowledgement_No": "NCRP2026TN00108",
        "State": "Tamil Nadu",
        "District": "Vellore",
        "Language": "Pure English",
        "Category": "Benign / False Report Test",
        "Crime_Additional_Information": (
            "The complainant mistakenly reported the official banking portal https://www.onlinesbi.sbi "
            "suspecting an OTP alert. No financial loss occurred."
        ),
        "Suspect_Details": "URL: https://www.onlinesbi.sbi"
    }
]

df_ncrp = pd.DataFrame(ncrp_rows)
df_ncrp.to_excel("datasets/ncrp_daily_sample.xlsx", index=False)
# utf-8-sig ensures Tamil Unicode renders cleanly if opened in MS Excel on Windows
df_ncrp.to_csv("datasets/ncrp_daily_sample.csv", index=False, encoding="utf-8-sig")

# 2. Synthetic UPI / Bank Transaction Logs (Mule Ring Fan-In & Fan-Out Pattern)
base_time = datetime(2026, 12, 14, 9, 0, 0)
txns = [
    ("UTR202612140001", "NCRP2026TN00101", "victim_01@oksbi", "ramesh.kyc99@okaxis", "UPI", 45000.00, 0),
    ("UTR202612140002", "NCRP2026TN00102", "victim_02@okhdfcbank", "ramesh.kyc99@okaxis", "UPI", 18500.00, 12),
    ("UTR202612140003", "NCRP2026TN00103", "victim_03@ybl", "ramesh.kyc99@okaxis", "UPI", 4500.00, 25),
    ("UTR202612140004", "NCRP2026TN00102", "victim_02@okhdfcbank", "fastpay.merchant88@ybl", "UPI", 10000.00, 30),
    ("UTR202612140005", "NCRP2026TN00106", "victim_06@okicici", "fastpay.merchant88@ybl", "UPI", 12000.00, 42),
    ("UTR202612140006", "NCRP2026TN00105", "victim_05@oksbi", "qr.collect77@paytm", "UPI", 19999.00, 55),
    ("IMPS20261214007", "NCRP2026TN00101", "ramesh.kyc99@okaxis", "ACC_918273645501", "IMPS", 65000.00, 60),
    ("IMPS20261214008", "NCRP2026TN00102", "fastpay.merchant88@ybl", "ACC_918273645501", "IMPS", 21500.00, 65),
    ("IMPS20261214009", "NCRP2026TN00105", "qr.collect77@paytm", "ACC_918273645501", "IMPS", 19500.00, 72),
    ("NEFT20261214010", "NCRP2026TN00104", "victim_04@hdfc", "ACC_918273645501", "NEFT", 150000.00, 90),
    ("RTGS20261214011", "NCRP2026TN00104", "ACC_918273645501", "MULE_EXIT_A_8821", "RTGS", 120000.00, 105),
    ("RTGS20261214012", "NCRP2026TN00104", "ACC_918273645501", "MULE_EXIT_B_9942", "RTGS", 130000.00, 110),
]

txn_rows = [
    {
        "txn_ref_id": t[0],
        "ncrp_complaint_id": t[1],
        "sender_account": t[2],
        "receiver_account": t[3],
        "payment_rail": t[4],
        "amount_inr": t[5],
        "txn_timestamp": (base_time + timedelta(minutes=t[6])).isoformat() + "Z"
    }
    for t in txns
]

pd.DataFrame(txn_rows).to_csv("datasets/upi_transactions_sample.csv", index=False, encoding="utf-8-sig")
print("Regenerated Pure English / Pure Tamil / Pure Tanglish datasets successfully!")