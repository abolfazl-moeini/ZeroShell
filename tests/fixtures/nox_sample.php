<?php
// Synthetic inert fixture for NOX shell v3 detection testing
// NOX shell v3
$nox_sig = 'NOX-SHELL-VERIFY-OK';
$seed = '/var/www/html';
$h = substr(md5($seed . 'nox24'), 0, 8);
$kf = '.nox_k.dat';
if (isset($_POST['nox_pw'])) {
    $pong = 'NOX_PONG';
}
