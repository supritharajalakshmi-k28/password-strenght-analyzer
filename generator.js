// Cryptographically secure password generator

/**
 * Generates a random integer in the range [min, max] using window.crypto.getRandomValues
 * @param {number} min 
 * @param {number} max 
 * @returns {number}
 */
function getRandomInt(min, max) {
    const range = max - min + 1;
    const maxUint32 = 0xffffffff;
    const array = new Uint32Array(1);
    
    let rand;
    // Prevent modulo bias
    do {
        window.crypto.getRandomValues(array);
        rand = array[0];
    } while (rand >= maxUint32 - (maxUint32 % range));

    return min + (rand % range);
}

/**
 * Gets a random character from a string using CSPRNG
 * @param {string} str 
 * @returns {string}
 */
function getRandomChar(str) {
    const index = getRandomInt(0, str.length - 1);
    return str.charAt(index);
}

/**
 * Generates a strong password suggestions based on options
 * @param {number} length 
 * @param {boolean} includeUpper 
 * @param {boolean} includeLower 
 * @param {boolean} includeNumber 
 * @param {boolean} includeSymbol 
 * @returns {string}
 */
function generatePassword(length, includeUpper, includeLower, includeNumber, includeSymbol) {
    const uppercaseChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lowercaseChars = 'abcdefghijklmnopqrstuvwxyz';
    const numberChars = '0123456789';
    const symbolChars = '!@#$%^&*()_+-=[]{}|;:\',./<>?';

    let charPool = '';
    const guaranteedChars = [];

    if (includeUpper) {
        charPool += uppercaseChars;
        guaranteedChars.push(getRandomChar(uppercaseChars));
    }
    if (includeLower) {
        charPool += lowercaseChars;
        guaranteedChars.push(getRandomChar(lowercaseChars));
    }
    if (includeNumber) {
        charPool += numberChars;
        guaranteedChars.push(getRandomChar(numberChars));
    }
    if (includeSymbol) {
        charPool += symbolChars;
        guaranteedChars.push(getRandomChar(symbolChars));
    }

    if (charPool === '') {
        return '';
    }

    const passwordChars = [];
    
    // Fill the remaining length with random choices from the pool
    const remainingLength = Math.max(0, length - guaranteedChars.length);
    for (let i = 0; i < remainingLength; i++) {
        passwordChars.push(getRandomChar(charPool));
    }

    // Add in the guaranteed characters to ensure all criteria are met
    const combined = passwordChars.concat(guaranteedChars.slice(0, length));

    // Fisher-Yates Shuffle using CSPRNG
    for (let i = combined.length - 1; i > 0; i--) {
        const j = getRandomInt(0, i);
        const temp = combined[i];
        combined[i] = combined[j];
        combined[j] = temp;
    }

    return combined.slice(0, length).join('');
}

// Expose helper functions globally
window.generatePassword = generatePassword;
