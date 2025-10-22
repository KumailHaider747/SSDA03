# Test Input Validation Functionality
Write-Host "=== Testing Input Validation ===" -ForegroundColor Cyan

# Test 1: Invalid transfer amount (negative)
Write-Host "`nTest 1: Invalid transfer amount (negative)" -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/accounts/1/transfer?amount=-100" -Method POST -Headers @{"Authorization"="Bearer invalid-token"} -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)"
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Invalid transfer amount (too large)
Write-Host "`nTest 2: Invalid transfer amount (too large)" -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/accounts/1/transfer?amount=2000000" -Method POST -Headers @{"Authorization"="Bearer invalid-token"} -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)"
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 3: Invalid username in login (too short)
Write-Host "`nTest 3: Invalid username in login (too short)" -ForegroundColor Yellow
try {
    $loginData = @{
        username = "ab"
        password = "password123"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/auth/login" -Method POST -Body $loginData -ContentType "application/json" -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)"
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 4: Invalid search query with SQL injection attempt
Write-Host "`nTest 4: Invalid search query with SQL injection attempt" -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users/search?q=test%27%3B%20DROP%20TABLE%20users%3B%20--" -Method GET -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)"
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 5: Valid login to get token
Write-Host "`nTest 5: Valid login to get token" -ForegroundColor Green
try {
    $loginData = @{
        username = "alice"
        password = "alice123"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/auth/login" -Method POST -Body $loginData -ContentType "application/json" -ErrorAction Stop
    Write-Host "Login successful! Token: $($response.token.Substring(0,20))..." -ForegroundColor Green
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`n=== Input Validation Tests Complete ===" -ForegroundColor Cyan
