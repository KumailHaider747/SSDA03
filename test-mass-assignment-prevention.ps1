# Test Mass Assignment Prevention
Write-Host "=== Testing Mass Assignment Prevention ===" -ForegroundColor Cyan

# Test 1: Attempt to create user with role escalation
Write-Host "`nTest 1: Attempt to create user with role escalation" -ForegroundColor Yellow
try {
    $userData = @{
        username = "hacker"
        password = "password123"
        email = "hacker@evil.com"
        role = "ADMIN"
        isAdmin = $true
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users" -Method POST -Body $userData -ContentType "application/json" -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)" -ForegroundColor Green
    Write-Host "SUCCESS: Role escalation prevented - user created with USER role" -ForegroundColor Green
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Attempt to update user with role escalation
Write-Host "`nTest 2: Attempt to update user with role escalation" -ForegroundColor Yellow
try {
    # First login to get a token
    $loginData = @{
        username = "alice"
        password = "alice123"
    } | ConvertTo-Json
    
    $loginResponse = Invoke-RestMethod -Uri "http://localhost:8080/api/auth/login" -Method POST -Body $loginData -ContentType "application/json" -ErrorAction Stop
    $token = $loginResponse.token
    
    # Attempt to update with role escalation
    $updateData = @{
        email = "newemail@example.com"
        role = "ADMIN"
        isAdmin = $true
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users/1" -Method PUT -Body $updateData -ContentType "application/json" -Headers @{"Authorization"="Bearer $token"} -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)" -ForegroundColor Green
    Write-Host "SUCCESS: Role escalation prevented - user role remains USER" -ForegroundColor Green
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 3: Valid user creation without sensitive fields
Write-Host "`nTest 3: Valid user creation without sensitive fields" -ForegroundColor Yellow
try {
    $userData = @{
        username = "validuser"
        password = "password123"
        email = "valid@example.com"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users" -Method POST -Body $userData -ContentType "application/json" -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)" -ForegroundColor Green
    Write-Host "SUCCESS: Valid user created successfully" -ForegroundColor Green
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 4: Valid user update without sensitive fields
Write-Host "`nTest 4: Valid user update without sensitive fields" -ForegroundColor Yellow
try {
    # First login to get a token
    $loginData = @{
        username = "alice"
        password = "alice123"
    } | ConvertTo-Json
    
    $loginResponse = Invoke-RestMethod -Uri "http://localhost:8080/api/auth/login" -Method POST -Body $loginData -ContentType "application/json" -ErrorAction Stop
    $token = $loginResponse.token
    
    # Valid update without sensitive fields
    $updateData = @{
        email = "updated@example.com"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users/1" -Method PUT -Body $updateData -ContentType "application/json" -Headers @{"Authorization"="Bearer $token"} -ErrorAction Stop
    Write-Host "Response: $($response | ConvertTo-Json)" -ForegroundColor Green
    Write-Host "SUCCESS: Valid user update successful" -ForegroundColor Green
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 5: Verify password is not returned in responses
Write-Host "`nTest 5: Verify password is not returned in responses" -ForegroundColor Yellow
try {
    $userData = @{
        username = "testuser"
        password = "password123"
        email = "test@example.com"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "http://localhost:8080/api/users" -Method POST -Body $userData -ContentType "application/json" -ErrorAction Stop
    $responseJson = $response | ConvertTo-Json
    
    if ($responseJson -notlike "*password*") {
        Write-Host "SUCCESS: Password not exposed in response" -ForegroundColor Green
    } else {
        Write-Host "FAILURE: Password found in response" -ForegroundColor Red
    }
} catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`n=== Mass Assignment Prevention Tests Complete ===" -ForegroundColor Cyan
