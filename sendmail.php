<?php
// sendmail.php - Secure Email Sending Script

// Error logging
ini_set('log_errors', 1);
ini_set('error_log', dirname(__FILE__) . '/error_log.txt');

// Rate limiting
session_start();
if (!isset($_SESSION['last_submit'])) {
    $_SESSION['last_submit'] = time();
}
$rate_limit_seconds = 10;
if (time() - $_SESSION['last_submit'] < $rate_limit_seconds) {
    die('Rate limit exceeded. Please try again later.');
}
$_SESSION['last_submit'] = time();

// Spam honeypot
if (!empty($_POST['honeypot'])) {
    die('Spam detected.');
}

// Input validation and sanitization
$to = filter_var(trim($_POST['to']), FILTER_SANITIZE_EMAIL);
$subject = filter_var(trim($_POST['subject']), FILTER_SANITIZE_STRING);
$message = filter_var(trim($_POST['message']), FILTER_SANITIZE_STRING);

// Sanitize header values
$headers = [];
if (isset($_POST['headers'])) {
    foreach ($_POST['headers'] as $key => $value) {
        $sanitized_key = filter_var(trim($key), FILTER_SANITIZE_STRING);
        $sanitized_value = filter_var(trim($value), FILTER_SANITIZE_STRING);
        $headers[] = $sanitized_key . ': ' . $sanitized_value;
    }
}

// Use PHPMailer if available
if (file_exists('PHPMailer/PHPMailer.php')) {
    require 'PHPMailer/PHPMailer.php';
    $mail = new PHPMailer;
    $mail->setFrom($from);
    $mail->addAddress($to);
    $mail->Subject = $subject;
    $mail->Body = $message;
    foreach ($headers as $header) {
        // PHPMailer uses AddCustomHeader
        $mail->addCustomHeader($header);
    }
    if (!$mail->send()) {
        error_log('Mailer Error: ' . $mail->ErrorInfo);
        die('Email sending failed.');
    }
} else {
    // Fallback to PHP mail() function
    $headers_string = implode('\r\n', $headers);
    if (!mail($to, $subject, $message, $headers_string)) {
        error_log('Mailer Error: Failed to send email using PHP mail() function.');
        die('Email sending failed.');
    }
}

// Success message
echo 'Email sent successfully!';
?>
