import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';

export class OnboardingWebview {
  public static currentPanel: OnboardingWebview | undefined;
  private readonly panel: vscode.WebviewPanel;
  private readonly authService: AuthService;
  private disposables: vscode.Disposable[] = [];

  private email = '';
  private name = '';

  private constructor(
    panel: vscode.WebviewPanel,
    authService: AuthService,
    prefilledEmail?: string,
    prefilledName?: string
  ) {
    this.panel = panel;
    this.authService = authService;
    this.email = prefilledEmail || '';
    this.name = prefilledName || '';

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);
    this.panel.webview.onDidReceiveMessage(
      async message => {
        switch (message.command) {
          case 'requestCode':
            await this.handleRequestCode(message.email, message.name);
            break;
          case 'verifyCode':
            await this.handleVerifyCode(message.email, message.otp, message.name);
            break;
          case 'cancel':
            this.panel.dispose();
            break;
        }
      },
      null,
      this.disposables
    );

    this.render();
  }

  public static show(
    _context: vscode.ExtensionContext,
    authService: AuthService,
    prefilledEmail?: string,
    prefilledName?: string
  ): OnboardingWebview {
    const column = vscode.window.activeTextEditor
      ? vscode.window.activeTextEditor.viewColumn
      : undefined;

    if (OnboardingWebview.currentPanel) {
      OnboardingWebview.currentPanel.panel.reveal(column);
      return OnboardingWebview.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      'envshareOnboarding',
      'EnvShare: Welcome & Account Setup',
      column || vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true
      }
    );

    OnboardingWebview.currentPanel = new OnboardingWebview(
      panel,
      authService,
      prefilledEmail,
      prefilledName
    );
    return OnboardingWebview.currentPanel;
  }

  private async handleRequestCode(email: string, name?: string): Promise<void> {
    this.email = (email || '').trim().toLowerCase();
    if (name) {
      this.name = name.trim();
    }

    if (!this.email || !this.email.includes('@')) {
      this.panel.webview.postMessage({
        command: 'showError',
        message: 'Please enter a valid email address.'
      });
      return;
    }

    this.panel.webview.postMessage({ command: 'setLoading', loading: true });

    try {
      const res = await this.authService.requestOtp(this.email);
      this.panel.webview.postMessage({
        command: 'codeSent',
        email: this.email,
        expiresInMinutes: res.expiresInMinutes,
        message: res.message,
        isExistingUser: Boolean(res.isExistingUser)
      });
    } catch (err: any) {
      this.panel.webview.postMessage({
        command: 'showError',
        message: err?.message || 'Failed to send verification code. Please check server connection.'
      });
    } finally {
      this.panel.webview.postMessage({ command: 'setLoading', loading: false });
    }
  }

  private async handleVerifyCode(email: string, otp: string, name?: string): Promise<void> {
    const cleanOtp = (otp || '').trim();
    if (cleanOtp.length !== 6 || !/^\d+$/.test(cleanOtp)) {
      this.panel.webview.postMessage({
        command: 'showError',
        message: 'Please enter a valid 6-digit numeric verification code.'
      });
      return;
    }

    this.panel.webview.postMessage({ command: 'setLoading', loading: true });

    try {
      const user = await this.authService.verifyOtp(email, cleanOtp, name);
      vscode.window.showInformationMessage(
        `Welcome to EnvShare, ${user.name}! Account connected successfully.`
      );
      this.panel.webview.postMessage({ command: 'success', user });
      setTimeout(() => {
        this.panel.dispose();
      }, 1200);
    } catch (err: any) {
      this.panel.webview.postMessage({
        command: 'showError',
        message: err?.message || 'Verification failed. Please check your code and try again.'
      });
    } finally {
      this.panel.webview.postMessage({ command: 'setLoading', loading: false });
    }
  }

  private render(): void {
    this.panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Welcome to EnvShare</title>
  <style>
    :root {
      --bg: var(--vscode-editor-background, #1e1e2e);
      --fg: var(--vscode-foreground, #cdd6f4);
      --card-bg: var(--vscode-sideBar-background, #181825);
      --border: var(--vscode-widget-border, #313244);
      --primary: var(--vscode-button-background, #89b4fa);
      --primary-fg: var(--vscode-button-foreground, #11111b);
      --primary-hover: var(--vscode-button-hoverBackground, #b4befe);
      --input-bg: var(--vscode-input-background, #11111b);
      --input-border: var(--vscode-input-border, #45475a);
      --error-bg: rgba(243, 139, 168, 0.15);
      --error-fg: #f38ba8;
      --success-bg: rgba(166, 227, 161, 0.15);
      --success-fg: #a6e3a1;
      --font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      background-color: var(--bg);
      color: var(--fg);
      font-family: var(--font-family);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }

    .container {
      width: 100%;
      max-width: 440px;
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 32px;
      box-shadow: 0 12px 36px rgba(0, 0, 0, 0.35);
      animation: fadeIn 0.3s ease-in-out;
    }

    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(12px); }
      to { opacity: 1; transform: translateY(0); }
    }

    .header {
      text-align: center;
      margin-bottom: 24px;
    }

    h1 {
      font-size: 22px;
      font-weight: 700;
      margin-bottom: 6px;
      letter-spacing: -0.5px;
    }

    .subtitle {
      font-size: 13px;
      color: var(--vscode-descriptionForeground, #a6adc8);
      line-height: 1.4;
    }

    .form-group {
      margin-bottom: 18px;
    }

    label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 6px;
      color: var(--vscode-descriptionForeground, #bac2de);
    }

    input[type="text"],
    input[type="email"] {
      width: 100%;
      padding: 11px 14px;
      border-radius: 6px;
      border: 1px solid var(--input-border);
      background: var(--input-bg);
      color: var(--fg);
      font-size: 14px;
      outline: none;
      transition: border-color 0.2s, box-shadow 0.2s;
    }

    input:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(137, 180, 250, 0.2);
    }

    .otp-input {
      font-family: 'Courier New', Courier, monospace;
      font-size: 24px !important;
      letter-spacing: 8px;
      text-align: center;
      font-weight: bold;
    }

    .btn {
      width: 100%;
      padding: 11px 16px;
      border-radius: 6px;
      border: none;
      background: var(--primary);
      color: var(--primary-fg);
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background 0.2s, transform 0.1s;
      margin-top: 8px;
    }

    .btn:hover {
      background: var(--primary-hover);
    }

    .btn:active {
      transform: scale(0.99);
    }

    .btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .btn-link {
      background: transparent;
      border: none;
      color: var(--primary);
      font-size: 12px;
      cursor: pointer;
      text-decoration: underline;
      padding: 0;
      margin-top: 12px;
      display: inline-block;
    }

    .alert {
      padding: 12px 14px;
      border-radius: 6px;
      font-size: 13px;
      margin-bottom: 18px;
      display: none;
    }

    .alert-error {
      background: var(--error-bg);
      color: var(--error-fg);
      border: 1px solid var(--error-fg);
    }

    .alert-success {
      background: var(--success-bg);
      color: var(--success-fg);
      border: 1px solid var(--success-fg);
    }

    .step-view {
      display: block;
    }

    .hidden {
      display: none !important;
    }

    .footer-note {
      margin-top: 20px;
      font-size: 11px;
      color: var(--vscode-descriptionForeground, #6c7086);
      text-align: center;
      line-height: 1.4;
    }

    .spinner {
      border: 2px solid rgba(255,255,255,0.2);
      border-radius: 50%;
      border-top: 2px solid currentColor;
      width: 14px;
      height: 14px;
      animation: spin 0.8s linear infinite;
      display: inline-block;
    }

    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Welcome to EnvShare</h1>
      <p class="subtitle">Secure, Zero-Knowledge Environment Variable Transfer</p>
    </div>

    <div id="errorAlert" class="alert alert-error"></div>
    <div id="successAlert" class="alert alert-success"></div>

    <!-- Step 1: Email Input View -->
    <div id="emailStepView" class="step-view">
      <div class="form-group">
        <label for="emailInput">Email</label>
        <input type="email" id="emailInput" placeholder="name@example.com" value="${this.email}" autofocus />
      </div>

      <button id="continueEmailBtn" class="btn">
        <span id="emailSpinner" class="spinner hidden"></span>
        <span id="continueEmailText">Continue</span>
      </button>

      <p class="footer-note">
        We will send a 6-digit one-time password (OTP) to verify your identity.
      </p>
    </div>

    <!-- Step 2: Name Prompt View (New Accounts Only) -->
    <div id="nameStepView" class="step-view hidden">
      <div style="text-align: center; margin-bottom: 16px;">
        <h2 style="font-size: 17px; font-weight: 600; margin-bottom: 4px;">What should we call you?</h2>
        <p style="font-size: 12px; color: var(--vscode-descriptionForeground);">Please enter your name to complete your profile.</p>
      </div>

      <div class="form-group">
        <label for="nameInput">Name</label>
        <input type="text" id="nameInput" placeholder="e.g. Richard" value="${this.name}" />
      </div>

      <button id="continueNameBtn" class="btn">
        <span id="nameSpinner" class="spinner hidden"></span>
        <span>Continue</span>
      </button>

      <div style="text-align: center; margin-top: 12px;">
        <button id="backToEmailBtn" class="btn-link">Use a different email</button>
      </div>
    </div>

    <!-- Step 3: OTP Verification View -->
    <div id="otpStepView" class="step-view hidden">
      <div class="form-group" style="text-align: center; margin-bottom: 14px;">
        <p style="font-size: 13px; color: var(--vscode-descriptionForeground);">Enter the 6-digit code sent to</p>
        <p style="font-size: 14px; font-weight: bold; margin-top: 2px;" id="targetEmailDisplay"></p>
        <button id="changeEmailBtn" class="btn-link">Change email</button>
      </div>

      <div class="form-group">
        <label for="otpInput" style="text-align: center;">Verification Code</label>
        <input type="text" id="otpInput" class="otp-input" maxlength="6" placeholder="000000" autocomplete="off" />
      </div>

      <button id="verifyOtpBtn" class="btn">
        <span id="verifySpinner" class="spinner hidden"></span>
        <span id="verifyText">Verify & Connect</span>
      </button>

      <div style="text-align: center; margin-top: 14px;">
        <button id="resendBtn" class="btn-link" disabled>Resend code (<span id="countdown">60</span>s)</button>
      </div>
    </div>
  </div>

  <script>
    const vscode = acquireVsCodeApi();

    const emailStepView = document.getElementById('emailStepView');
    const nameStepView = document.getElementById('nameStepView');
    const otpStepView = document.getElementById('otpStepView');

    const emailInput = document.getElementById('emailInput');
    const nameInput = document.getElementById('nameInput');
    const otpInput = document.getElementById('otpInput');
    const targetEmailDisplay = document.getElementById('targetEmailDisplay');

    const continueEmailBtn = document.getElementById('continueEmailBtn');
    const continueEmailText = document.getElementById('continueEmailText');
    const emailSpinner = document.getElementById('emailSpinner');

    const continueNameBtn = document.getElementById('continueNameBtn');
    const backToEmailBtn = document.getElementById('backToEmailBtn');

    const verifyOtpBtn = document.getElementById('verifyOtpBtn');
    const verifyText = document.getElementById('verifyText');
    const verifySpinner = document.getElementById('verifySpinner');

    const changeEmailBtn = document.getElementById('changeEmailBtn');
    const resendBtn = document.getElementById('resendBtn');
    const countdownEl = document.getElementById('countdown');

    const errorAlert = document.getElementById('errorAlert');
    const successAlert = document.getElementById('successAlert');

    let currentEmail = '';
    let currentName = '';
    let isExistingUser = false;
    let timerInterval = null;

    function showError(msg) {
      errorAlert.textContent = msg;
      errorAlert.style.display = 'block';
      successAlert.style.display = 'none';
    }

    function showSuccess(msg) {
      successAlert.textContent = msg;
      successAlert.style.display = 'block';
      errorAlert.style.display = 'none';
    }

    function hideAlerts() {
      errorAlert.style.display = 'none';
      successAlert.style.display = 'none';
    }

    function showView(viewToShow) {
      emailStepView.classList.add('hidden');
      nameStepView.classList.add('hidden');
      otpStepView.classList.add('hidden');
      viewToShow.classList.remove('hidden');
    }

    function startCooldown(seconds) {
      let remaining = seconds;
      resendBtn.disabled = true;
      countdownEl.textContent = remaining;
      resendBtn.innerHTML = 'Resend code (' + remaining + 's)';

      clearInterval(timerInterval);
      timerInterval = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
          clearInterval(timerInterval);
          resendBtn.disabled = false;
          resendBtn.innerHTML = 'Resend code';
        } else {
          resendBtn.innerHTML = 'Resend code (' + remaining + 's)';
        }
      }, 1000);
    }

    // Email Step submission
    continueEmailBtn.addEventListener('click', () => {
      hideAlerts();
      currentEmail = emailInput.value.trim();
      if (!currentEmail || !currentEmail.includes('@')) {
        showError('Please enter a valid email address.');
        return;
      }
      vscode.postMessage({
        command: 'requestCode',
        email: currentEmail
      });
    });

    emailInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        continueEmailBtn.click();
      }
    });

    // Name Step submission (New Accounts)
    continueNameBtn.addEventListener('click', () => {
      hideAlerts();
      currentName = nameInput.value.trim();
      if (!currentName) {
        showError('Please enter your name.');
        return;
      }
      showView(otpStepView);
      targetEmailDisplay.textContent = currentEmail;
      otpInput.value = '';
      otpInput.focus();
    });

    nameInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        continueNameBtn.click();
      }
    });

    backToEmailBtn.addEventListener('click', () => {
      hideAlerts();
      showView(emailStepView);
      emailInput.focus();
    });

    // OTP Step submission
    verifyOtpBtn.addEventListener('click', () => {
      hideAlerts();
      const code = otpInput.value.trim();
      if (code.length !== 6) {
        showError('Please enter the full 6-digit code.');
        return;
      }
      vscode.postMessage({
        command: 'verifyCode',
        email: currentEmail,
        name: currentName,
        otp: code
      });
    });

    otpInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        verifyOtpBtn.click();
      }
    });

    changeEmailBtn.addEventListener('click', () => {
      hideAlerts();
      clearInterval(timerInterval);
      showView(emailStepView);
      emailInput.focus();
    });

    resendBtn.addEventListener('click', () => {
      hideAlerts();
      vscode.postMessage({
        command: 'requestCode',
        email: currentEmail,
        name: currentName
      });
    });

    window.addEventListener('message', event => {
      const msg = event.data;
      switch (msg.command) {
        case 'setLoading':
          if (msg.loading) {
            continueEmailBtn.disabled = true;
            emailSpinner.classList.remove('hidden');
            continueNameBtn.disabled = true;
            verifyOtpBtn.disabled = true;
            verifySpinner.classList.remove('hidden');
          } else {
            continueEmailBtn.disabled = false;
            emailSpinner.classList.add('hidden');
            continueNameBtn.disabled = false;
            verifyOtpBtn.disabled = false;
            verifySpinner.classList.add('hidden');
          }
          break;

        case 'codeSent':
          isExistingUser = Boolean(msg.isExistingUser);
          targetEmailDisplay.textContent = msg.email;
          startCooldown(60);

          if (isExistingUser) {
            // Existing user: continue directly to OTP
            showView(otpStepView);
            otpInput.value = '';
            otpInput.focus();
            showSuccess('Verification code sent to ' + msg.email);
          } else {
            // New user: ask "What should we call you?"
            showView(nameStepView);
            nameInput.focus();
            showSuccess('Verification code sent to ' + msg.email);
          }
          break;

        case 'showError':
          showError(msg.message);
          break;

        case 'success':
          showSuccess('Successfully connected as ' + msg.user.name + '! Finishing setup...');
          break;
      }
    });
  </script>
</body>
</html>`;
  }

  public dispose(): void {
    OnboardingWebview.currentPanel = undefined;
    this.panel.dispose();
    while (this.disposables.length) {
      const d = this.disposables.pop();
      if (d) {
        d.dispose();
      }
    }
  }
}
