<?php

declare(strict_types=1);

// Router of the PHP built-in server used by CurlHttpClientTest

switch (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
    case '/redirect':
        header('X-Hop: first');
        header('Location: /keys', true, 302);
        break;
    case '/file':
        header('Location: file:///etc/passwd', true, 302);
        break;
    case '/large':
        echo str_repeat('x', 2_000_000);
        break;
    case '/slow':
        sleep(3);
        break;
    default:
        header('X-Hop: last');
        echo '{"keys":[]}';
}
