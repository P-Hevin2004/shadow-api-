from django import forms
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from django.contrib.auth.models import User
from .models import ScanTarget
from .connectors.validators import DEFAULT_MAX_FILE_SIZE_BYTES


class LogUploadForm(forms.Form):
    """Form for uploading server access log files for passive analysis."""

    domain = forms.CharField(
        required=False,
        label='Target Domain / Website (Optional)',
        help_text='Enter the website domain to associate with this passive traffic analysis.',
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-dark',
            'id': 'log-domain-input',
            'placeholder': 'e.g., example.com',
        })
    )

    scan_id = forms.IntegerField(
        required=False,
        min_value=1,
        widget=forms.HiddenInput()
    )

    log_file = forms.FileField(
        required=True,
        label='Server Log File',
        help_text='Upload any Nginx or Apache access log file (.log, .txt, .gz). Maximum size is 50 MB.',
        widget=forms.ClearableFileInput(attrs={
            'class': 'form-control form-control-dark',
            'id': 'log-file-input',
            'accept': '.log,.txt,.gz',
        })
    )

    def clean_log_file(self):
        log_file = self.cleaned_data['log_file']
        name = (getattr(log_file, 'name', '') or '').lower()
        if not any(name.endswith(ext) for ext in ('.log', '.txt', '.gz')):
            raise forms.ValidationError(
                'Only .log, .txt, and .gz files are accepted.'
            )
        if getattr(log_file, 'size', 0) <= 0:
            raise forms.ValidationError('Uploaded log file cannot be empty.')
        if log_file.size > DEFAULT_MAX_FILE_SIZE_BYTES:
            raise forms.ValidationError(
                'Log file too large. Maximum size is 50 MB.'
            )
        return log_file

    def clean_domain(self):
        domain = self.cleaned_data.get('domain', '').strip()
        if domain:
            import re
            domain = re.sub(r'^https?://', '', domain).rstrip('/')
            domain = domain.split('/')[0].strip()
        return domain


class ConnectorUploadForm(forms.Form):
    """Form for uploading structured discovery/telemetry artifacts via registered connectors."""

    CONNECTOR_CHOICES = [
        ('har', 'HTTP Archive (HAR 1.2)'),
        ('pcap', 'PCAP / PCAPNG Capture'),
        ('dns', 'Passive DNS Dataset'),
        ('ct', 'Certificate Transparency / PEM'),
        ('ct_logs', 'Certificate Transparency Logs'),
        ('ct_connector', 'Certificate Transparency Connector'),
        ('javascript', 'Static JavaScript Source'),
        ('html', 'Static HTML Document'),
        ('server_log', 'Server Access Log'),
    ]

    ALLOWED_EXTENSIONS = {
        'har': ('.har', '.json'),
        'pcap': ('.pcap', '.pcapng', '.cap'),
        'dns': ('.json', '.jsonl', '.csv', '.tsv', '.txt'),
        'ct': ('.json', '.jsonl', '.crt', '.pem', '.cer', '.txt'),
        'ct_logs': ('.json', '.jsonl', '.crt', '.pem', '.cer', '.txt'),
        'ct_connector': ('.json', '.jsonl', '.crt', '.pem', '.cer', '.txt'),
        'javascript': ('.js', '.mjs', '.ts', '.jsx', '.tsx', '.txt'),
        'html': ('.html', '.htm', '.xhtml', '.txt'),
        'server_log': ('.log', '.txt', '.gz'),
    }

    connector_type = forms.ChoiceField(
        choices=CONNECTOR_CHOICES,
        required=True,
        widget=forms.Select(attrs={
            'class': 'form-select form-control-dark',
            'id': 'connector-type-select',
        }),
    )
    evidence_file = forms.FileField(
        required=True,
        widget=forms.ClearableFileInput(attrs={
            'class': 'form-control form-control-dark',
            'id': 'connector-file-input',
        }),
    )
    scan_id = forms.IntegerField(required=False, min_value=1)
    domain = forms.CharField(
        required=False,
        max_length=255,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-dark',
            'id': 'connector-domain-input',
            'placeholder': 'e.g., api.example.com',
        }),
    )
    submission_token = forms.CharField(required=False, max_length=128, widget=forms.HiddenInput())

    def clean_domain(self):
        domain = (self.cleaned_data.get('domain') or '').strip()
        if domain:
            import re
            domain = re.sub(r'^https?://', '', domain).rstrip('/')
            domain = domain.split('/')[0].strip()
        return domain

    def clean(self):
        cleaned = super().clean()
        ctype = (cleaned.get('connector_type') or '').lower()
        upload = cleaned.get('evidence_file')
        if ctype and upload:
            name = (getattr(upload, 'name', '') or '').lower()
            allowed = self.ALLOWED_EXTENSIONS.get(ctype, ())
            if allowed and not any(name.endswith(ext) for ext in allowed):
                raise forms.ValidationError(
                    f"Unsupported file extension for '{ctype}'. Allowed: {', '.join(allowed)}"
                )
            if getattr(upload, 'size', 0) <= 0:
                raise forms.ValidationError('Uploaded evidence file cannot be empty.')
            if upload.size > DEFAULT_MAX_FILE_SIZE_BYTES:
                raise forms.ValidationError('Uploaded evidence file exceeds maximum size of 50 MB.')
        return cleaned


class ScanForm(forms.ModelForm):
    """Form for initiating a new domain scan."""

    legal_agreement = forms.BooleanField(
        required=True,
        label='I confirm that I have authorization to scan this target domain.',
        help_text='You must have explicit permission or a bug bounty program authorization before scanning any domain.'
    )

    class Meta:
        model = ScanTarget
        fields = ['domain', 'notes']
        widgets = {
            'domain': forms.TextInput(attrs={
                'class': 'form-control form-control-lg form-control-dark',
                'placeholder': 'e.g., example.com, 192.168.1.1:8080, localhost:3000',
                'id': 'domain-input',
                'autocomplete': 'off',
            }),
            'notes': forms.Textarea(attrs={
                'class': 'form-control form-control-dark',
                'placeholder': 'Optional notes about this scan...',
                'rows': 3,
                'id': 'notes-input',
            }),
        }

    def clean_domain(self):
        from .utils.network import validate_scan_target_input
        raw_domain = self.cleaned_data.get('domain', '')
        try:
            return validate_scan_target_input(raw_domain)
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from exc


class RegistrationForm(UserCreationForm):
    """User registration form with dark-themed styling."""

    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'class': 'form-control form-control-dark',
            'placeholder': 'you@example.com',
            'id': 'reg-email',
            'autocomplete': 'email',
        })
    )

    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({
            'class': 'form-control form-control-dark',
            'placeholder': 'Choose a username',
            'id': 'reg-username',
            'autocomplete': 'username',
        })
        self.fields['password1'].widget.attrs.update({
            'class': 'form-control form-control-dark',
            'placeholder': 'Create a password',
            'id': 'reg-password1',
            'autocomplete': 'new-password',
        })
        self.fields['password2'].widget.attrs.update({
            'class': 'form-control form-control-dark',
            'placeholder': 'Confirm your password',
            'id': 'reg-password2',
            'autocomplete': 'new-password',
        })

    def save(self, commit=True):
        user = super().save(commit=False)
        user.email = self.cleaned_data['email']
        if commit:
            user.save()
        return user


class LoginForm(AuthenticationForm):
    """Login form with dark-themed styling."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({
            'class': 'form-control form-control-dark',
            'placeholder': 'Username',
            'id': 'login-username',
            'autocomplete': 'username',
        })
        self.fields['password'].widget.attrs.update({
            'class': 'form-control form-control-dark',
            'placeholder': 'Password',
            'id': 'login-password',
            'autocomplete': 'current-password',
        })


class UserProfileForm(forms.ModelForm):
    """Form for editing user profile information."""

    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']
        widgets = {
            'first_name': forms.TextInput(attrs={
                'class': 'form-control form-control-dark',
                'placeholder': 'First name',
                'id': 'profile-firstname',
            }),
            'last_name': forms.TextInput(attrs={
                'class': 'form-control form-control-dark',
                'placeholder': 'Last name',
                'id': 'profile-lastname',
            }),
            'email': forms.EmailInput(attrs={
                'class': 'form-control form-control-dark',
                'placeholder': 'Email address',
                'id': 'profile-email',
            }),
        }
