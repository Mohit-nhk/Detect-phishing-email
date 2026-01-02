import re

# Define lists for checks
urgent_words = ["urgent", "immediate", "act now", "limited time", "deadline", "important", "alert"]
suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".win", ".bid", ".loan"]
shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly", "tiny.cc"]

def extract_urls(text):
    # Regex to find URLs in the text
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\$\\$,]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    return re.findall(url_pattern, text)

def check_urgent(text):
    # Count occurrences of urgent words
    count = sum(1 for word in urgent_words if word.lower() in text.lower())
    return count > 0

def check_suspicious_links(text):
    urls = extract_urls(text)
    for url in urls:
        # Check for suspicious TLDs
        for tld in suspicious_tlds:
            if url.endswith(tld):
                return True
        # Check for URL shorteners
        for shortener in shorteners:
            if shortener in url:
                return True
    return False

def detect_phishing(email_content):
    urgent = check_urgent(email_content)
    suspicious_links = check_suspicious_links(email_content)
    
    if suspicious_links:
        return "High risk"
    elif urgent:
        return "Suspicious"
    else:
        return "Safe"

# Example usage
if __name__ == "__main__":
    # Sample email content
    email = """
    Subject: Urgent: Your Account Needs Immediate Action
    
    Dear User,
    
    We have detected unusual activity on your account. Please click the link below to verify your identity immediately.
    
    http://secure-bank-login.xyz/verify
    
    Failure to act now may result in account suspension.
    
    Best regards,
    Bank Support
    """
    
    result = detect_phishing(email)
    print(f"Phishing Detection Result: {result}")