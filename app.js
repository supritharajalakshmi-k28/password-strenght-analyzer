/**
 * Password Strength Analyzer - Core Logic
 */

document.addEventListener("DOMContentLoaded", () => {
    // Cache UI elements
    const passwordInput = document.getElementById("password-input");
    const togglePasswordBtn = document.getElementById("toggle-password");
    const toggleIcon = togglePasswordBtn.querySelector("i");
    
    const strengthMeter = document.getElementById("strength-meter-fill");
    const scoreText = document.getElementById("score-text");
    const strengthText = document.getElementById("strength-level");
    const entropyValueText = document.getElementById("entropy-value");
    
    // Checklist items
    const checkLength = document.getElementById("chk-length");
    const checkUpper = document.getElementById("chk-upper");
    const checkLower = document.getElementById("chk-lower");
    const checkNumber = document.getElementById("chk-number");
    const checkSymbol = document.getElementById("chk-symbol");
    
    // Feedback and Warnings
    const warningContainer = document.getElementById("warning-container");
    const commonWarning = document.getElementById("common-warning");
    const reuseWarning = document.getElementById("reuse-warning");
    const suggestionsList = document.getElementById("suggestions-list");
    
    // Generator Controls
    const genLengthSlider = document.getElementById("gen-length");
    const genLengthValue = document.getElementById("gen-length-value");
    const genUpper = document.getElementById("gen-upper");
    const genLower = document.getElementById("gen-lower");
    const genNumber = document.getElementById("gen-number");
    const genSymbol = document.getElementById("gen-symbol");
    const generateBtn = document.getElementById("generate-btn");
    const generatedPasswordInput = document.getElementById("generated-password");
    const copyBtn = document.getElementById("copy-btn");
    const copyTooltip = document.getElementById("copy-tooltip");
    
    // History Controls
    const logHistoryBtn = document.getElementById("log-history-btn");
    const clearHistoryBtn = document.getElementById("clear-history-btn");
    const historyList = document.getElementById("history-list");
    const noHistoryMsg = document.getElementById("no-history-msg");
    
    // Theme Mode
    const themeToggleBtn = document.getElementById("theme-toggle");
    
    // --- Initial Configurations & State ---
    let currentTheme = localStorage.getItem("password_analyzer_theme") || "dark";
    document.documentElement.setAttribute("data-theme", currentTheme);
    updateThemeToggleButtonIcon();

    // History log list from local storage
    let passwordHistory = JSON.parse(localStorage.getItem("password_analyzer_history")) || [];
    renderHistoryUI();

    // --- Helpers ---
    
    // SHA-256 Hashing helper using Web Crypto API
    async function sha256(message) {
        const msgBuffer = new TextEncoder().encode(message);
        const hashBuffer = await crypto.subtle.digest("SHA-256", msgBuffer);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        const hashHex = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
        return hashHex;
    }

    // Toggle Theme
    themeToggleBtn.addEventListener("click", () => {
        currentTheme = currentTheme === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", currentTheme);
        localStorage.setItem("password_analyzer_theme", currentTheme);
        updateThemeToggleButtonIcon();
    });

    function updateThemeToggleButtonIcon() {
        const icon = themeToggleBtn.querySelector("i");
        if (currentTheme === "dark") {
            icon.className = "fas fa-sun";
            themeToggleBtn.title = "Switch to Light Mode";
        } else {
            icon.className = "fas fa-moon";
            themeToggleBtn.title = "Switch to Dark Mode";
        }
    }

    // Toggle Password Visibility
    togglePasswordBtn.addEventListener("click", () => {
        if (passwordInput.type === "password") {
            passwordInput.type = "text";
            toggleIcon.className = "fas fa-eye-slash";
            togglePasswordBtn.title = "Hide Password";
        } else {
            passwordInput.type = "password";
            toggleIcon.className = "fas fa-eye";
            togglePasswordBtn.title = "Show Password";
        }
    });

    // Update Generator slider label
    genLengthSlider.addEventListener("input", (e) => {
        genLengthValue.textContent = e.target.value;
    });

    // Generate Strong Password Suggestion
    function generateAndDisplaySuggestion() {
        const length = parseInt(genLengthSlider.value, 10);
        const u = genUpper.checked;
        const l = genLower.checked;
        const n = genNumber.checked;
        const s = genSymbol.checked;

        if (!u && !l && !n && !s) {
            alert("Please select at least one character type to generate a password.");
            return;
        }

        const generated = window.generatePassword(length, u, l, n, s);
        generatedPasswordInput.value = generated;
    }

    generateBtn.addEventListener("click", generateAndDisplaySuggestion);

    // Copy Generated Password to Clipboard
    copyBtn.addEventListener("click", async () => {
        const val = generatedPasswordInput.value;
        if (!val) return;
        
        try {
            await navigator.clipboard.writeText(val);
            copyTooltip.classList.add("visible");
            setTimeout(() => {
                copyTooltip.classList.remove("visible");
            }, 2000);
        } catch (err) {
            console.error("Could not copy password: ", err);
        }
    });

    // --- Core Password Strength Analysis Engine ---
    
    // Detect sequential sequences: e.g. "abc", "123", "qwe"
    function detectSequentialPatterns(password) {
        const sequences = [
            "abcdefghijklmnopqrstuvwxyz",
            "01234567890",
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm"
        ];
        
        const lower = password.toLowerCase();
        let matches = 0;
        
        // Check for 3-character runs in alphabetical, numeric, or keyboard order
        for (let i = 0; i < lower.length - 2; i++) {
            const triplet = lower.substring(i, i + 3);
            for (const seq of sequences) {
                if (seq.includes(triplet) || seq.split("").reverse().join("").includes(triplet)) {
                    matches++;
                    break;
                }
            }
        }
        return matches;
    }

    // Detect repeated characters (e.g., "aaa", "111")
    function detectRepeatedCharacters(password) {
        let repeatedCount = 0;
        const matches = password.match(/(.)\1{2,}/g); // Matches 3 or more of same character
        if (matches) {
            repeatedCount = matches.reduce((acc, match) => acc + match.length, 0);
        }
        return repeatedCount;
    }

    // Real-time strength analyzer
    async function analyzePassword() {
        const password = passwordInput.value;
        
        if (!password) {
            resetUI();
            return;
        }

        let score = 0;
        const suggestions = [];

        // Check for requirements checklist first
        const hasUpper = /[A-Z]/.test(password);
        const hasLower = /[a-z]/.test(password);
        const hasNumber = /[0-9]/.test(password);
        const hasSymbol = /[^A-Za-z0-9]/.test(password);
        const len = password.length;

        // Update Checklist UI
        updateRequirementUI(checkLength, len >= 12);
        updateRequirementUI(checkUpper, hasUpper);
        updateRequirementUI(checkLower, hasLower);
        updateRequirementUI(checkNumber, hasNumber);
        updateRequirementUI(checkSymbol, hasSymbol);

        // 1. Scoring: Length
        if (len >= 16) {
            score += 35;
        } else if (len >= 12) {
            score += 25;
        } else if (len >= 8) {
            score += 15;
        } else {
            score += 5;
            suggestions.push("Increase password length (aim for at least 12 characters).");
        }

        // 2. Scoring: Variety
        if (hasLower) score += 15;
        else suggestions.push("Add lowercase letters (a-z).");

        if (hasUpper) score += 15;
        else suggestions.push("Add uppercase letters (A-Z).");

        if (hasNumber) score += 15;
        else suggestions.push("Add numerical digits (0-9).");

        if (hasSymbol) score += 15;
        else suggestions.push("Add special characters (e.g. !, @, #, $, %).");

        // Bonus: Combined diversity
        let categories = 0;
        if (hasLower) categories++;
        if (hasUpper) categories++;
        if (hasNumber) categories++;
        if (hasSymbol) categories++;
        
        if (categories >= 4) {
            score += 5;
        }

        // 3. Penalties: Repeated and sequential patterns
        const sequentialMatches = detectSequentialPatterns(password);
        if (sequentialMatches > 0) {
            score -= Math.min(20, sequentialMatches * 5);
            suggestions.push("Avoid consecutive sequences (like '123', 'abc', or keyboard lines).");
        }

        const repeatedCount = detectRepeatedCharacters(password);
        if (repeatedCount > 0) {
            score -= Math.min(15, repeatedCount * 3);
            suggestions.push("Avoid repeated characters (like 'aaa' or '1111').");
        }

        // 4. Common password check (dictionary attack mitigation)
        const isCommon = window.COMMON_PASSWORDS.some(p => p.toLowerCase() === password.toLowerCase());
        if (isCommon) {
            score = 5; // force very weak
            commonWarning.classList.remove("hidden");
            suggestions.push("This password is on the list of most common passwords and is extremely vulnerable to dictionary attacks.");
        } else {
            commonWarning.classList.add("hidden");
        }

        // Bound score between 0 and 100
        score = Math.max(0, Math.min(100, score));

        // 5. Calculate Entropy
        let poolSize = 0;
        if (hasLower) poolSize += 26;
        if (hasUpper) poolSize += 26;
        if (hasNumber) poolSize += 10;
        if (hasSymbol) poolSize += 33; // Standard standard symbol pool
        
        let entropy = 0;
        if (poolSize > 0 && len > 0) {
            entropy = Math.round(len * Math.log2(poolSize));
        }
        entropyValueText.textContent = `${entropy} bits`;

        // 6. Check Password History Hashing (Reuse detection)
        const currentHash = await sha256(password);
        const isReused = passwordHistory.some(item => item.hash === currentHash);
        if (isReused) {
            reuseWarning.classList.remove("hidden");
            suggestions.push("This password hash matches a previously analyzed password in your secure log. Avoid reuse!");
        } else {
            reuseWarning.classList.add("hidden");
        }

        if (commonWarning.classList.contains("hidden") && reuseWarning.classList.contains("hidden")) {
            warningContainer.classList.add("hidden");
        } else {
            warningContainer.classList.remove("hidden");
        }

        // 7. Map Score to Strength Level
        let strength = "Very Weak";
        let meterColor = "#ef4444"; // red
        
        if (score > 80) {
            strength = "Very Strong";
            meterColor = "#22c55e"; // green
        } else if (score > 60) {
            strength = "Strong";
            meterColor = "#84cc16"; // lime
        } else if (score > 40) {
            strength = "Medium";
            meterColor = "#eab308"; // yellow
        } else if (score > 20) {
            strength = "Weak";
            meterColor = "#f97316"; // orange
        }

        // Update UI displays
        scoreText.textContent = `${score}%`;
        strengthText.textContent = strength;
        
        // Color variables on CSS for custom styling
        strengthMeter.style.width = `${score}%`;
        strengthMeter.style.backgroundColor = meterColor;
        
        // Populate suggestions
        suggestionsList.innerHTML = "";
        if (suggestions.length === 0) {
            const successLi = document.createElement("li");
            successLi.className = "success-tip";
            successLi.innerHTML = `<i class="fas fa-check-circle"></i> Excellent! Your password is secure.`;
            suggestionsList.appendChild(successLi);
        } else {
            suggestions.forEach(tip => {
                const li = document.createElement("li");
                li.innerHTML = `<i class="fas fa-exclamation-circle"></i> ${tip}`;
                suggestionsList.appendChild(li);
            });
        }
    }

    function updateRequirementUI(element, isValid) {
        const icon = element.querySelector("i");
        if (isValid) {
            element.classList.add("valid");
            element.classList.remove("invalid");
            icon.className = "fas fa-check-circle";
        } else {
            element.classList.remove("valid");
            element.classList.add("invalid");
            icon.className = "far fa-circle";
        }
    }

    function resetUI() {
        strengthMeter.style.width = "0%";
        scoreText.textContent = "0%";
        strengthText.textContent = "Enter password";
        entropyValueText.textContent = "0 bits";
        warningContainer.classList.add("hidden");
        commonWarning.classList.add("hidden");
        reuseWarning.classList.add("hidden");
        
        // Reset requirements icons
        [checkLength, checkUpper, checkLower, checkNumber, checkSymbol].forEach(elem => {
            elem.classList.remove("valid", "invalid");
            elem.querySelector("i").className = "far fa-circle";
        });
        
        suggestionsList.innerHTML = `<li><i class="fas fa-info-circle"></i> Type a password to view strength details.</li>`;
    }

    // Listener for input
    passwordInput.addEventListener("input", analyzePassword);

    // --- Save check history securely ---
    async function logPasswordCheck() {
        const password = passwordInput.value;
        if (!password) {
            alert("Please enter a password before logging it.");
            return;
        }

        const score = parseInt(scoreText.textContent, 10);
        const strength = strengthText.textContent;
        const currentHash = await sha256(password);

        // Check if hash already exists in history
        const alreadyExists = passwordHistory.some(item => item.hash === currentHash);
        if (alreadyExists) {
            alert("This password check is already recorded in history!");
            return;
        }

        // Record ONLY SHA-256 hash, never raw password
        const timestamp = Date.now();
        const dateObj = new Date(timestamp);
        const dateString = dateObj.toLocaleDateString() + " " + dateObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

        const historyItem = {
            hash: currentHash,
            timestamp: timestamp,
            strength: strength,
            dateString: dateString,
            score: score
        };

        // Prepend to history log
        passwordHistory.unshift(historyItem);
        // Limit history to last 10 entries for demonstration
        if (passwordHistory.length > 10) {
            passwordHistory.pop();
        }

        localStorage.setItem("password_analyzer_history", JSON.stringify(passwordHistory));
        renderHistoryUI();
        
        // Re-analyze password to trigger reuse warning if they just added it
        analyzePassword();
    }

    logHistoryBtn.addEventListener("click", logPasswordCheck);

    // Clear history
    clearHistoryBtn.addEventListener("click", () => {
        if (confirm("Are you sure you want to clear your local password check logs? This action is irreversible.")) {
            passwordHistory = [];
            localStorage.removeItem("password_analyzer_history");
            renderHistoryUI();
            analyzePassword();
        }
    });

    function renderHistoryUI() {
        if (passwordHistory.length === 0) {
            noHistoryMsg.style.display = "block";
            historyList.innerHTML = "";
            return;
        }

        noHistoryMsg.style.display = "none";
        historyList.innerHTML = "";

        passwordHistory.forEach(item => {
            const card = document.createElement("div");
            card.className = "history-card";
            
            // Map strength label to tag color
            let tagColorClass = "tag-very-weak";
            if (item.strength === "Very Strong") tagColorClass = "tag-very-strong";
            else if (item.strength === "Strong") tagColorClass = "tag-strong";
            else if (item.strength === "Medium") tagColorClass = "tag-medium";
            else if (item.strength === "Weak") tagColorClass = "tag-weak";

            // Visual demonstration showing only hashed text to illustrate security
            const truncatedHash = item.hash.substring(0, 10) + "..." + item.hash.substring(54);

            card.innerHTML = `
                <div class="history-card-header">
                    <span class="history-hash" title="SHA-256 Hex: ${item.hash}">
                        <i class="fas fa-fingerprint"></i> Hash: ${truncatedHash}
                    </span>
                    <span class="history-tag ${tagColorClass}">${item.strength}</span>
                </div>
                <div class="history-card-footer">
                    <span>Score: ${item.score}%</span>
                    <span><i class="far fa-clock"></i> ${item.dateString}</span>
                </div>
            `;
            historyList.appendChild(card);
        });
    }

    // Run password generator suggestion on load
    generateAndDisplaySuggestion();
});
