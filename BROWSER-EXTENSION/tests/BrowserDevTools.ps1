function Invoke-BrowserCommand($Endpoint, $Method, $Parameters) {
    $socket = [Net.WebSockets.ClientWebSocket]::new()
    $deadline = [Threading.CancellationTokenSource]::new(5000)
    try {
        [void] $socket.ConnectAsync([uri]$Endpoint, $deadline.Token).GetAwaiter().GetResult()
        $request = @{ id = 1; method = $Method; params = $Parameters } | ConvertTo-Json -Depth 4 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($request)
        [void] $socket.SendAsync([ArraySegment[byte]]::new($bytes), [Net.WebSockets.WebSocketMessageType]::Text,
            $true, $deadline.Token).GetAwaiter().GetResult()
        $buffer = [ArraySegment[byte]]::new((New-Object byte[] 4096))
        do {
            $body = [IO.MemoryStream]::new()
            try {
                do {
                    $chunk = $socket.ReceiveAsync($buffer, $deadline.Token).GetAwaiter().GetResult()
                    if ($chunk.MessageType -ne [Net.WebSockets.WebSocketMessageType]::Text -or $body.Length + $chunk.Count -gt 65536) {
                        throw 'Unexpected browser automation response.'
                    }
                    $body.Write($buffer.Array, 0, $chunk.Count)
                } until ($chunk.EndOfMessage)
                $reply = [Text.Encoding]::UTF8.GetString($body.ToArray()) | ConvertFrom-Json
            } finally { $body.Dispose() }
        } until ($reply.id -eq 1)
        if ($reply.error) { throw "Browser automation rejected $Method ($($reply.error.code)): $($reply.error.message)" }
        if ($reply.result.exceptionDetails) { throw "Browser automation rejected $Method." }
        return $reply.result
    } finally { $socket.Dispose(); $deadline.Dispose() }
}

function Read-PageValue($Endpoint, $Expression) {
    (Invoke-BrowserCommand $Endpoint 'Runtime.evaluate' @{ expression = $Expression; returnByValue = $true; awaitPromise = $true }).result.value
}
