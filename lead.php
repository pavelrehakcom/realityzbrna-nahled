<?php
/*
 * Prijem poptavek z formulare (stejny origin) – realityzbrna.cz
 * 1) zasifrovana zaloha mimo web root (../lead-data), 2) odpoved {"ok":true},
 * 3) po odeslani odpovedi preposlani do Google tabulky (Apps Script), opakovani pozdeji.
 * Zadne e-maily, zadne logy s osobnimi udaji, zadny vypis odeslanych dat.
 */
declare(strict_types=1);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '0');
error_reporting(0);

const LEAD_SITE = 'realityzbrna.cz';
const LEAD_ENDPOINT = 'https://script.google.com/macros/s/AKfycbx9oMljG-kJ7Pcv35ftr5ii21uggz_uF0lpVSTifGOxqMU_ADOp9wKMPFt0abtkq5JzDA/exec';
const LEAD_ORIGINS = ['https://www.realityzbrna.cz', 'https://realityzbrna.cz'];
const LEAD_MAX_BYTES = 16384;
const LEAD_RETENTION = 7776000;      // 90 dni (3 mesice) – pak se zaloha maze
const LEAD_RATE_MAX = 20;            // max. pozadavku z jedne IP ...
const LEAD_RATE_WINDOW = 600;        // ... za 10 minut
const LEAD_FORWARD_TIMEOUT = 25;
const LEAD_RETRY_MIN_AGE = 60;       // neodeslane starsi nez 60 s se zkusi znovu
const LEAD_RETRY_BATCH = 10;

$LEAD_DIR = dirname(__DIR__) . '/lead-data';

function lead_json(int $code, array $body): void {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, max-age=0');
    header('X-Content-Type-Options: nosniff');
    header('X-Robots-Tag: noindex, nofollow');
    $out = json_encode($body);
    header('Content-Length: ' . strlen($out));
    echo $out;
}

function lead_finish(): void {
    if (function_exists('fastcgi_finish_request')) { fastcgi_finish_request(); }
    else { @ob_end_flush(); @flush(); }
}

function lead_dirs(string $base): bool {
    foreach (['', '/pending', '/sent', '/rl'] as $d) {
        $p = $base . $d;
        if (!is_dir($p) && !@mkdir($p, 0700, true) && !is_dir($p)) return false;
    }
    $ht = $base . '/.htaccess';
    if (!is_file($ht)) {
        @file_put_contents($ht, "Require all denied\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\nOptions -Indexes\n");
    }
    if (!is_file($base . '/index.html')) @file_put_contents($base . '/index.html', '');
    return true;
}

// Klic pro sifrovani zaloh: vznikne na serveru pri prvnim pouziti, mimo web root, nic nevypisuje.
function lead_key(string $base): ?string {
    $kf = $base . '/key.php';
    if (is_file($kf)) {
        $k = include $kf;
        if (is_string($k)) { $raw = base64_decode($k, true); if ($raw !== false && strlen($raw) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES) return $raw; }
        return null;
    }
    $raw = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    $tmp = $kf . '.' . bin2hex(random_bytes(6)) . '.tmp';
    if (@file_put_contents($tmp, "<?php\nreturn '" . base64_encode($raw) . "';\n", LOCK_EX) === false) return null;
    @chmod($tmp, 0600);
    if (!@rename($tmp, $kf)) { @unlink($tmp); }
    clearstatcache(true, $kf);
    $k = include $kf;
    $raw2 = is_string($k) ? base64_decode($k, true) : false;
    return ($raw2 !== false && strlen((string)$raw2) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES) ? $raw2 : null;
}

function lead_name(string $key, string $leadId): string {
    return substr(hash_hmac('sha256', 'lead:' . $leadId, $key), 0, 40) . '.rec';
}

function lead_seal(string $key, array $rec): string {
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return base64_encode($nonce . sodium_crypto_secretbox(json_encode($rec), $nonce, $key));
}

function lead_open(string $key, string $blob): ?array {
    $raw = base64_decode(trim($blob), true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) return null;
    $pt = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $key);
    if ($pt === false) return null;
    $r = json_decode($pt, true);
    return is_array($r) ? $r : null;
}

function lead_write(string $path, string $content): bool {
    $tmp = $path . '.' . bin2hex(random_bytes(6)) . '.tmp';
    if (@file_put_contents($tmp, $content, LOCK_EX) === false) return false;
    @chmod($tmp, 0600);
    if (!@rename($tmp, $path)) { @unlink($tmp); return false; }
    return true;
}

// Preposlani do Apps Scriptu; true jen pri odpovedi {"ok":true}
function lead_forward(array $data, string $endpoint): bool {
    if (!function_exists('curl_init')) return false;
    $ch = curl_init($endpoint);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query($data),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => LEAD_FORWARD_TIMEOUT,
        CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
    ]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if (!is_string($body) || $code !== 200) return false;
    $j = json_decode($body, true);
    return is_array($j) && ($j['ok'] ?? null) === true;
}

// Zpracuje jeden zaznam z pending/: preposle a presune do sent/, jinak zvysi pocet pokusu
function lead_process(string $base, string $key, string $file, string $endpoint): bool {
    $fh = @fopen($file, 'r');
    if (!$fh) return false;
    if (!flock($fh, LOCK_EX | LOCK_NB)) { fclose($fh); return false; }
    clearstatcache(true, $file);
    if (!is_file($file)) { flock($fh, LOCK_UN); fclose($fh); return false; }
    $rec = lead_open($key, (string)stream_get_contents($fh));
    if ($rec === null || !isset($rec['data']) || !is_array($rec['data'])) { flock($fh, LOCK_UN); fclose($fh); return false; }
    $ok = lead_forward($rec['data'], $endpoint);
    $rec['attempts'] = (int)($rec['attempts'] ?? 0) + 1;
    $rec['last_attempt'] = time();
    if ($ok) {
        $rec['forwarded'] = true;
        $rec['forwarded_at'] = time();
        $dest = $base . '/sent/' . basename($file);
        if (lead_write($dest, lead_seal($key, $rec))) { @touch($dest, (int)($rec['received'] ?? time())); @unlink($file); }
    } else {
        $rec['forwarded'] = false;
        $mt = (int)($rec['received'] ?? time());
        if (lead_write($file, lead_seal($key, $rec))) @touch($file, $mt);
    }
    flock($fh, LOCK_UN); fclose($fh);
    return $ok;
}

function lead_retry_pending(string $base, string $key, string $endpoint, ?string $skip = null): void {
    $lock = @fopen($base . '/.retry.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { if ($lock) fclose($lock); return; }
    $files = glob($base . '/pending/*.rec') ?: [];
    $n = 0;
    foreach ($files as $f) {
        if ($skip !== null && $f === $skip) continue;
        if (time() - (int)@filemtime($f) < LEAD_RETRY_MIN_AGE) continue; // cerstve – zpracuje je jejich vlastni pozadavek
        if ($n++ >= LEAD_RETRY_BATCH) break;
        lead_process($base, $key, $f, $endpoint);
    }
    flock($lock, LOCK_UN); fclose($lock);
}

function lead_purge(string $base): void {
    $stamp = $base . '/.purge.stamp';
    if (is_file($stamp) && time() - (int)@filemtime($stamp) < 3600) return;
    @touch($stamp);
    $now = time();
    foreach (['pending', 'sent'] as $d) {
        foreach (glob($base . '/' . $d . '/*') ?: [] as $f) {
            if ($now - (int)@filemtime($f) > LEAD_RETENTION) @unlink($f);
        }
    }
    foreach (glob($base . '/rl/*') ?: [] as $f) { if ($now - (int)@filemtime($f) > 86400) @unlink($f); }
    foreach (glob($base . '/*/*.tmp') ?: [] as $f) { if ($now - (int)@filemtime($f) > 3600) @unlink($f); }
}

function lead_rate_ok(string $base, string $key): bool {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $xff = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
    if ($xff !== '') { $ip = trim(explode(',', $xff)[0]) . '|' . $ip; }
    $f = $base . '/rl/' . substr(hash_hmac('sha256', 'rl:' . $ip, $key), 0, 32);
    $fh = @fopen($f, 'c+');
    if (!$fh) return true;
    @chmod($f, 0600);
    flock($fh, LOCK_EX);
    $list = json_decode((string)stream_get_contents($fh), true);
    $now = time();
    $list = array_values(array_filter(is_array($list) ? $list : [], function ($t) use ($now) { return is_int($t) && $now - $t < LEAD_RATE_WINDOW; }));
    $ok = count($list) < LEAD_RATE_MAX;
    if ($ok) $list[] = $now;
    ftruncate($fh, 0); rewind($fh); fwrite($fh, json_encode($list));
    flock($fh, LOCK_UN); fclose($fh);
    return $ok;
}

function lead_len(string $s): int { return function_exists('mb_strlen') ? mb_strlen($s, 'UTF-8') : strlen($s); }

function lead_origin_ok(): bool {
    $origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin !== '') return in_array($origin, LEAD_ORIGINS, true);
    $ref = (string)($_SERVER['HTTP_REFERER'] ?? '');
    foreach (LEAD_ORIGINS as $o) { if (strpos($ref, $o . '/') === 0) return true; }
    return false;
}

// ---------------------------------------------------------------------------
$method = (string)($_SERVER['REQUEST_METHOD'] ?? '');

// Lehke "tiknuti" z nactene stranky: odpovi hned, pak zkusi doposlat neodeslane zalohy.
if ($method === 'GET' && isset($_GET['tick'])) {
    lead_json(200, ['ok' => true]);
    lead_finish();
    if (!lead_origin_ok()) exit;
    ignore_user_abort(true);
    @set_time_limit(120);
    if (!lead_dirs($LEAD_DIR)) exit;
    $key = lead_key($LEAD_DIR);
    if ($key === null) exit;
    $stamp = $LEAD_DIR . '/.tick.stamp';
    if (is_file($stamp) && time() - (int)@filemtime($stamp) < 30) exit;
    @touch($stamp);
    lead_retry_pending($LEAD_DIR, $key, LEAD_ENDPOINT);
    lead_purge($LEAD_DIR);
    exit;
}

if ($method !== 'POST') { header('Allow: POST'); lead_json(405, ['ok' => false]); exit; }
if (!lead_origin_ok()) { lead_json(403, ['ok' => false]); exit; }
$len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($len <= 0 || $len > LEAD_MAX_BYTES) { lead_json(413, ['ok' => false]); exit; }
$ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
if (strpos($ct, 'application/x-www-form-urlencoded') !== 0) { lead_json(415, ['ok' => false]); exit; }

$in = $_POST;
$str = function (string $k, int $max) use ($in): string {
    $v = $in[$k] ?? '';
    if (!is_string($v)) return '';
    $v = trim(preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v) ?? '');
    return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
};

// Honeypot: tvarit se OK, nic neukladat
if ($str('hp_check', 200) !== '' || $str('website', 200) !== '') { lead_json(200, ['ok' => true]); exit; }

if (!lead_dirs($LEAD_DIR)) { lead_json(503, ['ok' => false]); exit; }
if (!function_exists('sodium_crypto_secretbox')) { lead_json(503, ['ok' => false]); exit; }
$key = lead_key($LEAD_DIR);
if ($key === null) { lead_json(503, ['ok' => false]); exit; }
if (!lead_rate_ok($LEAD_DIR, $key)) { lead_json(429, ['ok' => false]); exit; }

$data = [
    'site' => LEAD_SITE,
    'typ' => $str('typ', 40),
    'kde' => $str('kde', 300),
    'popis' => $str('popis', 2000),
    'jm' => $str('jm', 200),
    'tel' => $str('tel', 40),
    'ok' => $str('ok', 10),
    'page' => $str('page', 1000),
];
foreach (['utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'fbclid', 'gclid'] as $k) {
    $v = $str($k, 500);
    if ($v !== '') $data[$k] = $v;
}
if ($data['popis'] === '') unset($data['popis']);
$leadId = $str('lead_id', 64);
if (!preg_match('/^[A-Za-z0-9_.-]{6,64}$/', $leadId)) $leadId = 'srv-' . bin2hex(random_bytes(8));
$data['lead_id'] = $leadId;
$data['hp_check'] = '';
$data['website'] = '';

// Validace (stejna pravidla jako formular)
$tel = preg_replace('/[\s\-()\/]/', '', $data['tel']) ?? '';
$valid = in_array($data['typ'], ['Byt', 'Dům', 'Pozemek', 'Jiné'], true)
    && lead_len($data['kde']) >= 2 && lead_len($data['jm']) >= 2
    && (preg_match('/^(\+?420)?[1-9]\d{8}$/', $tel) || preg_match('/^\+\d{9,14}$/', $tel))
    && $data['ok'] === 'Ano';
if (!$valid) { lead_json(422, ['ok' => false]); exit; }

$name = lead_name($key, $leadId);
$pendingFile = $LEAD_DIR . '/pending/' . $name;
$sentFile = $LEAD_DIR . '/sent/' . $name;

// Duplicita (opakovane odeslani stejne poptavky): uz je ulozena
if (is_file($sentFile) || is_file($pendingFile)) {
    lead_json(200, ['ok' => true]);
    lead_finish();
    exit;
}

$rec = ['lead_id' => $leadId, 'received' => time(), 'forwarded' => false, 'attempts' => 0, 'data' => $data];
$stored = lead_write($pendingFile, lead_seal($key, $rec));

if ($stored) {
    // Zaloha je bezpecne ulozena -> potvrdit hned, preposlat az po odeslani odpovedi
    lead_json(200, ['ok' => true]);
    lead_finish();
    ignore_user_abort(true);
    @set_time_limit(120);
    lead_process($LEAD_DIR, $key, $pendingFile, LEAD_ENDPOINT);
    lead_retry_pending($LEAD_DIR, $key, LEAD_ENDPOINT, $pendingFile);
    lead_purge($LEAD_DIR);
    exit;
}

// Zalohu se nepodarilo zapsat: zkusit preposlat hned, OK jen pri potvrzeni
if (lead_forward($data, LEAD_ENDPOINT)) { lead_json(200, ['ok' => true]); exit; }
lead_json(503, ['ok' => false]);
exit;
