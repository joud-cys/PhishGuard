import tkinter as tk
from tkinter import messagebox, filedialog
import re
from urllib.parse import urlparse
import math
from difflib import SequenceMatcher

# ---------------------------
# High-risk lists & patterns
# ---------------------------

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "buff.ly", "bit.do", "shorte.st", "is.gd", "adf.ly"
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "cloud", "info", "monster", "click",
    "tokyo", "gq", "ml", "cf", "tk", "bid", "loan", "country", "br"
}

KEYWORDS = {
    "login", "secure", "verify", "update", "reset", "bank",
    "wallet", "signin", "account", "confirm", "admin", "wp-admin"
}

BRAND_NAMES = {
    "google", "facebook", "apple", "paypal", "microsoft",
    "amazon", "icloud", "ebay", "dropbox", "netflix"
}

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".zip", ".rar", ".js", ".vbs", ".scr", ".cmd", ".bat"
]

# ---------------------------
# Homoglyph mapping (partial, common look-alikes)
# Strict mode: presence of any non-ASCII / punycode triggers CRITICAL alert
# ---------------------------

HOMOGLYPH_MAP = {
    # greek
    '\u03bf': 'o',  # omicron
    '\u03b1': 'a',  # alpha
    '\u03b5': 'e',  # epsilon
    '\u03b9': 'i',  # iota
    '\u03bb': 'l',  # lambda -> l (rare)
    '\u03c1': 'p',  # rho -> p
    '\u03c4': 't',  # tau -> t
    # cyrillic
    '\u0430': 'a',  # a
    '\u0435': 'e',  # e
    '\u0438': 'i',  # i
    '\u043e': 'o',  # o
    '\u0440': 'p',  # r -> p-like
    '\u0441': 'c',  # s -> c-like
    '\u0455': 's',
    '\u04cf': 'i',
    # latin fullwidth and other similar forms
    '\uff10': '0',  # fullwidth 0
    '\uff11': '1',
    '\uff12': '2',
    '\uff13': '3',
    '\uff14': '4',
    '\uff15': '5',
    '\uff16': '6',
    '\uff17': '7',
    '\uff18': '8',
    '\uff19': '9',
    '\uff21': 'A', '\uff22': 'B', '\uff23': 'C', '\uff24': 'D', '\uff25': 'E',
    '\uff26': 'F', '\uff27': 'G', '\uff28': 'H', '\uff29': 'I', '\uff2a': 'J',
    '\uff2b': 'K', '\uff2c': 'L', '\uff2d': 'M', '\uff2e': 'N', '\uff2f': 'O',
    '\uff30': 'P', '\uff31': 'Q', '\uff32': 'R', '\uff33': 'S', '\uff34': 'T',
    '\uff35': 'U', '\uff36': 'V', '\uff37': 'W', '\uff38': 'X', '\uff39': 'Y',
    '\uff3a': 'Z',
    # symbol substitutions commonly used by attackers
    '@': 'a',
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '5': 's',
    '$': 's',
    '!': 'i',
    '|': 'l',
}

# ---------------------------
# Utility functions
# ---------------------------

def url_entropy(s: str):
    """Calculates the Shannon entropy of a string (domain-level)."""
    if not s:
        return 0.0
    netloc = urlparse("http://" + s).netloc.lower()
    if not netloc:
        return 0.0
    probs = [float(netloc.count(c)) / len(netloc) for c in set(netloc)]
    return -sum(p * math.log2(p) for p in probs)

def is_ip_address(domain):
    """Checks if the netloc is a standard IPv4 address."""
    return re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain)

def contains_non_ascii(s: str):
    """Checks for non-ASCII characters (often used in homograph attacks)."""
    return any(ord(c) > 127 for c in s)

def normalize_homoglyphs(s: str):
    """
    Replace known homoglyph characters with ASCII equivalents using HOMOGLYPH_MAP.
    Returns the normalized string and a flag indicating whether any replacements occurred.
    """
    replaced = False
    out_chars = []
    for ch in s:
        if ch in HOMOGLYPH_MAP:
            out_chars.append(HOMOGLYPH_MAP[ch])
            replaced = True
        else:
            out_chars.append(ch)
    return "".join(out_chars), replaced

def normalize_domain_typo(s: str):
    """
    Normalizes ASCII-looking substitutions and common leetspeak manipulations
    for fuzzy matching (e.g., 0->o, 1->l, @->a, 3->e, rn->m approximations).
    Also strips hyphens and dots for similarity checks.
    """
    s = s.lower()
    s = s.replace('0', 'o')
    s = s.replace('1', 'l')
    s = s.replace('3', 'e')
    s = s.replace('5', 's')
    s = s.replace('@', 'a')
    s = s.replace('$', 's')
    s = s.replace('rn', 'm')
    s = s.replace('vv', 'w')
    s = s.replace('-', '')
    s = s.replace('.', '')
    return s

def levenshtein_distance(s1, s2):
    """
    Calculates the Levenshtein distance between two strings (measures similarity).
    Dynamic programming approach.
    """
    if s1 == s2:
        return 0
    if len(s1) == 0:
        return len(s2)
    if len(s2) == 0:
        return len(s1)
    v0 = list(range(len(s2) + 1))
    v1 = [0] * (len(s2) + 1)
    for i in range(len(s1)):
        v1[0] = i + 1
        for j in range(len(s2)):
            cost = 0 if s1[i] == s2[j] else 1
            v1[j + 1] = min(v1[j] + 1, v0[j + 1] + 1, v0[j] + cost)
        v0, v1 = v1, v0
    return v0[len(s2)]

def is_similar_str(a, b, threshold=0.8):
    """SequenceMatcher ratio for fuzzy matching (used as an alternative)."""
    if not a or not b:
        return False
    return SequenceMatcher(None, a, b).ratio() >= threshold

# ---------------------------
# Improved brand impersonation
# ---------------------------

def brand_impersonation(domain):
    """
    Checks for:
      - Homoglyph/punycode (strict mode)
      - Typosquatting via normalization + Levenshtein distance
      - Deceptive brand keyword usage (brand buried in subdomains or path)
    Returns: (is_phishing_flag, brand_name, detection_type)
    """
    domain_lower = domain.lower()
    domain_parts = domain_lower.split(".")
    # Determine the registered (second-level) domain where possible
    if len(domain_parts) >= 2:
        registered = domain_parts[-2]  # second-to-last part (e.g., 'arnazon-support' from www.arnazon-support.com)
    else:
        registered = domain_parts[0] if domain_parts else domain_lower

    main_segment = registered

    # 1) Punycode (explicit) detection
    if domain_lower.startswith("xn--"):
        return True, None, "CRITICAL: Punycode domain (possible homograph) detected"

    # 2) Non-ASCII characters -> Strict mode: treat as critical
    if contains_non_ascii(domain_lower):
        # normalization is optional for further checks, but strict mode flags it anyway
        return True, None, "CRITICAL: Non-ASCII (homoglyph) characters detected"

    # 3) Normalized substitution and fuzzy checks
    normalized_main = normalize_domain_typo(main_segment)
    for brand in BRAND_NAMES:
        brand_norm = normalize_domain_typo(brand)

        # (A) Exact normalized match but original different -> substitution attack
        if normalized_main == brand_norm and main_segment != brand:
            return True, brand, "CRITICAL: Homoglyph/substitution normalized match"

        # (B) Brand substring inside normalized registered domain -> e.g., 'amazonsupport' contains 'amazon'
        if brand_norm in normalized_main and main_segment != brand:
            return True, brand, "CRITICAL: Brand name appears in registered domain (substring match)"

        # (C) Levenshtein-based fuzzy: small edit distance on normalized forms
        dist = levenshtein_distance(normalized_main, brand_norm)
        if dist <= 2 and main_segment != brand and abs(len(normalized_main) - len(brand_norm)) <= 2:
            return True, brand, f"CRITICAL: Typosquatting detected (Levenshtein distance {dist})"

        # (D) High similarity after normalization (SequenceMatcher)
        if is_similar_str(normalized_main, brand_norm, threshold=0.85) and normalized_main != brand_norm:
            return True, brand, "CRITICAL: High similarity after normalization"

        # (E) Brand keyword present in deceptive position anywhere in full domain (subdomain/path),
        # but skip when the registered domain itself is the brand (legitimate)
        if brand in domain_lower:
            if len(domain_parts) >= 2 and domain_parts[-2] == brand:
                # legitimate registered domain equals brand, skip
                continue
            return True, brand, "Brand keyword found in deceptive position"

    return False, None, None

# ---------------------------
# Fully Updated evaluate_url()
# ---------------------------

def evaluate_url(url):
    # Prepend scheme if missing
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url

    detailed_findings = []
    total_score = 0

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path
    tld = domain.split(".")[-1] if domain else ""
    main_domain = domain.split(".")[-2] if domain and len(domain.split(".")) >= 2 else domain.split(".")[0] if domain else ""

    # Helper to add findings
    def add_finding(reason, score):
        nonlocal total_score
        detailed_findings.append((reason, score))
        total_score += score

    # ---------------------------
    # CRITICAL RISK WEIGHTS
    # ---------------------------

    # 1. Insecure Protocol
    if url.startswith("http://"):
        add_finding("Uses HTTP (not secure)", 25)

    # 2. Known Shortener
    if domain in SHORTENERS:
        add_finding("Known URL shortener used", 50)

    # 3. Raw IP Address
    is_ip = bool(is_ip_address(domain))
    if is_ip:
        add_finding("URL uses raw IP address", 45)

    # 4. Suspicious TLD (only run if not an IP)
    if not is_ip and tld in SUSPICIOUS_TLDS:
        add_finding(f"Suspicious TLD: .{tld}", 30)

    # 5. Punycode / Homograph (STRICT mode): any punycode or non-ASCII triggers CRITICAL
    if domain.startswith("xn--"):
        add_finding("Punycode domain detected (possible homograph attack)", 50)
    elif contains_non_ascii(domain):
        add_finding("Non-ASCII characters detected in domain (homograph risk) - STRICT MODE", 50)

    # 6. Typosquatting and Brand Impersonation Check (Integrated Fuzzy Logic)
    brand_flag, brand_name, detection_type = brand_impersonation(domain)
    if brand_flag:
        if detection_type and detection_type.startswith("CRITICAL"):
            add_finding(f"{detection_type} ('{main_domain}' resembles '{brand_name}')", 75)
        elif detection_type:
            add_finding(f"{detection_type} ('{main_domain}' related to '{brand_name}')", 50)
        else:
            add_finding(f"Brand impersonation suspected: '{brand_name}'", 50)

    # 7. Malware Extensions (path-level)
    path_lower = path.lower()
    malicious_ext_score = 0

    # Check for double extensions (e.g., file.pdf.exe)
    if '.' in path_lower:
        parts = path_lower.split('.')
        if len(parts) >= 3:
            last_ext = '.' + parts[-1]
            if any(last_ext == e for e in SUSPICIOUS_EXTENSIONS):
                add_finding("CRITICAL: Contains double file extension (likely malicious)", 35)
                malicious_ext_score += 35

    # Direct suspicious file extension at the end of path
    for ext in SUSPICIOUS_EXTENSIONS:
        if path_lower.endswith(ext):
            if malicious_ext_score == 0:
                add_finding(f"CRITICAL: Path ends with malicious file extension: {ext}", 35)
            break

    # ---------------------------
    # MEDIUM RISK WEIGHTS
    # ---------------------------
    url_lower = url.lower()

    # 8. Phishing Keyword Detection (path/subdomain) - avoid matching legitimate main domain
    for keyword in KEYWORDS:
        if keyword in url_lower and keyword not in main_domain:
            add_finding(f"Contains phishing keyword: '{keyword}' in path/subdomain", 15)
            break  # Only score once for keywords

    # 9. Obfuscation: Percentage Encoding (e.g., %2E etc.)
    if "%" in url:
        add_finding("Contains percent-encoding (possible obfuscation)", 15)

    # 10. Excessive Length
    if len(domain) > 30 or len(path) > 80:
        add_finding("URL unusually long", 10)

    # 11. Too many subdomains
    if not is_ip and domain.count(".") >= 3:
        add_finding("Too many subdomains (4+ domain parts)", 10)

    # ---------------------------
    # LOW RISK WEIGHTS
    # ---------------------------

    # 12. Excessive Hyphens
    if domain.count("-") > 4:
        add_finding("Excessive hyphens in domain (possible obfuscation)", 5)

    # 13. Excessive Path Segments
    if path.count('/') > 5:
        add_finding("Excessive path segments", 5)

    # 14. @ Symbol Obfuscation
    if "@" in url:
        add_finding("Contains '@' symbol (obfuscation, user:pass format)", 10)

    # 15. High Entropy
    entropy = url_entropy(domain)
    if entropy > 4.5:
        add_finding(f"High domain entropy ({entropy:.2f})", 10)

    # ---------------------------
    # CAP SCORE AT 100
    # ---------------------------
    score = min(total_score, 100)

    # ---------------------------
    # FINAL CLASSIFICATION
    # ---------------------------
    if score >= 70:
        result = "PHISHING (HIGH RISK)"
        color = "red"
    elif score >= 40:
        result = "SUSPICIOUS (MEDIUM RISK)"
        color = "orange"
    else:
        result = "SAFE (LOW RISK)"
        color = "green"

    return score, result, color, detailed_findings

# ---------------------------
# GUI functions
# ---------------------------

def analyze_single():
    url = entry.get().strip()
    if not url:
        messagebox.showerror("Error", "Please enter a URL.")
        return

    score, result, color, detailed_findings = evaluate_url(url)
    result_label.config(text=f"{result}", fg=color)  # Removed the score display

    # Clear previous details in the Text widget
    details_text.delete("1.0", tk.END)

    if not detailed_findings:
        details_text.insert(tk.END, "No suspicious features detected.")
    else:
        # Insert only the reasons for the suspicious detection, not the scores
        for reason, _ in detailed_findings:
            details_text.insert(tk.END, f"- {reason}\n")


def analyze_file():
    file_path = filedialog.askopenfilename(
        title="Select file with URLs",
        filetypes=[("Text or CSV", ".txt;.csv")]
    )
    if not file_path:
        return

    output = []
    output.append("URL,Classification,Score,Reasons")

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                url = line.strip()
                if not url or url.startswith("#"):
                    continue
                score, result, _, detailed_findings = evaluate_url(url)
                reason_strings = [f"{reason} (+{contribution})" for reason, contribution in detailed_findings]
                reasons = "; ".join(reason_strings) if reason_strings else "N/A"
                output.append(f'"{url}","{result}",{score},"{reasons}"')
    except Exception as e:
        messagebox.showerror("File Error", f"An error occurred while reading the file: {e}")
        return

    save_path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV File", "*.csv")]
    )
    if not save_path:
        return

    try:
        with open(save_path, "w", encoding="utf-8") as f:
            f.write("\n".join(output))
    except Exception as e:
        messagebox.showerror("File Error", f"An error occurred while saving the file: {e}")
        return

    messagebox.showinfo("Success", f"Batch analysis complete!\nResults saved to {save_path}")

# ---------------------------
# Build Tkinter window
# ---------------------------

def create_gui():
    global entry, result_label, details_text

    root = tk.Tk()
    root.title("PhishGuard – Deterministic Phishing Detector (Strict Homoglyph Mode)")
    root.geometry("750x520")
    root.resizable(False, False)

    bg_color = "#fafafa"
    btn_color = "#1976D2"
    btn_fg = "white"
    font_main = ("Helvetica", 12)
    font_result = ("Helvetica", 16, "bold")

    root.config(bg=bg_color)

    tk.Label(root, text="Enter URL:", font=font_main, bg=bg_color).pack(pady=(15, 5))
    entry = tk.Entry(root, width=80, font=font_main, bd=2, relief=tk.GROOVE)
    entry.pack(pady=5, padx=10)

    btn_frame = tk.Frame(root, bg=bg_color)
    btn_frame.pack(pady=10)

    tk.Button(
        btn_frame,
        text="Analyze Single URL",
        command=analyze_single,
        font=font_main,
        bg=btn_color,
        fg=btn_fg,
        relief=tk.RAISED,
        width=22
    ).pack(side=tk.LEFT, padx=10)

    tk.Button(
        btn_frame,
        text="Analyze File (Batch)",
        command=analyze_file,
        font=font_main,
        bg="#008CBA",
        fg=btn_fg,
        relief=tk.RAISED,
        width=22
    ).pack(side=tk.LEFT, padx=10)

    tk.Label(root, text="Analysis Result:", font=font_main, bg=bg_color).pack(pady=(10, 0))

    result_label = tk.Label(root, text="Enter a URL to analyze", font=font_result, bg=bg_color)
    result_label.pack(pady=5)

    tk.Label(root, text="Detection Details:", font=font_main, bg=bg_color).pack(pady=(10, 0))

    details_text = tk.Text(root, height=14, width=88, font=("Consolas", 10), bd=2, relief=tk.SUNKEN)
    details_text.pack(pady=10, padx=20)

    root.mainloop()

if __name__ == '__main__':
    create_gui()