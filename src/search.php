<?php
// search.php - Patient & Medical Record Search Proxy (Refactored)
require_once __DIR__ . '/db_config.php';

// Default to empty string if 'keyword' isn't supplied, avoiding an
// undefined-index warning that could leak internal state to output.
$keyword = $_GET['keyword'] ?? '';

// SECURITY FIX 1: Separation of data and command (was: raw SQL concatenation).
// The query text below contains a named placeholder (:kw) instead of the
// value itself. PDO sends this template to MySQL and gets it PARSED AND
// COMPILED FIRST, before any user data exists in the request at all.
$stmt = $pdo->prepare(
    "SELECT id, name, illness_history FROM patient_records WHERE name LIKE :kw"
);

// The actual keyword is bound here, in a separate step, as literal DATA.
// Even if $keyword contains quotes, UNION, or SQL comment sequences,
// it can only ever be treated as the value of :kw — it is never
// re-parsed as SQL syntax, so classic UNION-based injection is impossible.
$stmt->bindValue(':kw', '%' . $keyword . '%', PDO::PARAM_STR);
$stmt->execute();
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

if (count($rows) > 0) {
    foreach ($rows as $row) {
        // SECURITY FIX 2: Context-aware output encoding (was: raw echo).
        // htmlspecialchars() converts <, >, &, ", ' into their HTML entity
        // equivalents at the exact point data crosses into the HTML stream,
        // so the browser's parser can only ever treat this as literal text,
        // never as a <script> tag or attribute-breaking markup.
        echo "Result found for keyword: " . htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8') . "<br>";
        echo "Patient: " . htmlspecialchars($row['name'], ENT_QUOTES, 'UTF-8')
            . " | History: " . htmlspecialchars($row['illness_history'], ENT_QUOTES, 'UTF-8') . "</div><hr>";
    }
} else {
    // SECURITY FIX 3: the "no results" branch was the one output point the
    // original developer forgot to encode — attacker-controlled $keyword
    // still needs escaping here even though no DB row is involved.
    echo "No records found for: " . htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
}

