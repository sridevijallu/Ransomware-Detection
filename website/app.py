from flask import Flask, render_template, request, redirect, session, url_for
import os
import hashlib
import re # Import regex module for password validation

app = Flask(__name__)
app.secret_key = 'your_secret_key_here' # **Remember to change this to a strong, random key**

UPLOAD_FOLDER = 'uploads'
# Added 'apk' to ALLOWED_EXTENSIONS
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'exe', 'apk'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Simulated ransomware hash list (you can expand this)
RANSOMWARE_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",   # empty file
    "44d88612fea8a8f36de82e1278abb02f"   # eicar test string MD5 (example)
}

# Simulated malicious APK hash list (example)
# In a real scenario, these would be hashes of known malicious APKs
MALICIOUS_APK_HASHES = {
    "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2", # Example malicious APK hash 1
    "f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9"  # Example malicious APK hash 2
}

# In-memory dictionary for users (for demonstration purposes)
USERS = {
    'sridevijallu17@gmail.com': {'password': 'Hinanna1@', 'username': 'Sridevi'},
    'joshitha821@gmail.com': {'password': 'joshitha2@', 'username': 'Joshitha'},
    'shravya721@gmail.com': {'password': 'Shravya3@', 'username': 'Shravya'}
}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def calculate_file_hash(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for block in iter(lambda: f.read(4096), b""):
            sha256.update(block)
    return sha256.hexdigest()

# Function to validate password based on the pattern used in register.html
def validate_password(password):
    # Password must start with a capital letter, contain at least one number and one '@' symbol.
    pattern = r"^[A-Z][A-Za-z0-9@]*[0-9]+.*[@]+.*"
    return re.match(pattern, password)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/details')
def details():
    return render_template('details.html')

@app.route('/preventions')
def preventions():
    return render_template('preventions.html')

@app.route('/newspaper')
def newspaper():
    return render_template('newspaper.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        # Check if email exists and password matches
        if email in USERS and USERS[email]['password'] == password:
            session['user'] = email
            return redirect(url_for('scan'))
        else:
            # Render login template with an error message
            return render_template('login.html', message='Invalid email or password.')

    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    message = None
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        # Basic validation for email and password
        if not email.endswith('@gmail.com'):
            message = 'Registration failed: Only Gmail addresses are allowed.'
        elif email in USERS:
            message = 'Registration failed: Email already registered.'
        elif not validate_password(password):
            message = 'Registration failed: Password must start with a capital letter, contain at least one number and one \'@\' symbol.'
        else:
            # Register the new user
            USERS[email] = {'password': password, 'username': username}
            message = 'Registration successful! Please login.'
            # Optionally redirect to login page after successful registration
            return redirect(url_for('login', message='Registration successful! Please login.'))

    return render_template('register.html', message=message)

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('home'))

@app.route('/scan', methods=['GET', 'POST'])
def scan():
    if 'user' not in session:
        return redirect(url_for('login'))

    result = None

    if request.method == 'POST':
        file = request.files.get('file')
        if file and allowed_file(file.filename):
            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(filepath)

            # --- Critical Change: Perform all checks before deleting the file ---
            file_hash = calculate_file_hash(filepath)
            file_extension = file.filename.rsplit('.', 1)[1].lower()

            if file_extension == 'apk':
                # APK-specific detection logic
                try:
                    file_size = os.path.getsize(filepath) # Get size BEFORE deleting
                    if file_hash in MALICIOUS_APK_HASHES:
                        result = "⚠ Malicious APK Detected! This file is unsafe."
                    elif file_size < 1024 * 100: # Example: APKs smaller than 100KB might be suspicious
                        result = "⚠️ Suspicious APK size. Further analysis recommended."
                    else:
                        result = "✅ APK appears safe. (Basic check)"
                except FileNotFoundError:
                    result = "Error: Could not access file for size check after save."
            elif file_hash in RANSOMWARE_HASHES: # Existing ransomware check for other files
                result = "⚠ Ransomware Detected! File is dangerous."
            else:
                result = "✅ File is safe."

            os.remove(filepath)   # Delete AFTER all checks are done
        else:
            result = "❌ Invalid file type."

    return render_template("scan.html", result=result)

@app.route('/profile')
def profile():
    # Check if user is logged in
    if 'user' in session:
        user_email = session['user']
        user_data = USERS.get(user_email) # Get user data from your USERS dictionary

        if user_data:
            username = user_data.get('username', 'Guest') # Default to 'Guest' if username not found
            return render_template('profile.html', username=username, email=user_email)
        else:
            # This case should ideally not happen if login/register flow is correct
            # but handles if a session user doesn't exist in USERS dict
            return redirect(url_for('login'))
    else:
        # If not logged in, redirect to login page
        return redirect(url_for('login'))

if __name__ == '__main__':
    # Create the uploads folder if it doesn't exist
    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER)
    app.run(debug=True)