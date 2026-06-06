// A list of the most common passwords compiled for instant warning detection
const COMMON_PASSWORDS = [
    "123456", "password", "123456789", "qwerty", "12345678", "111111", "1234567",
    "12345", "1234567890", "1234", "password123", "admin", "1234567890", "123456789",
    "p@ssword", "p@55w0rd", "pass123", "iloveyou", "princess", "sunshine", "welcome",
    "football", "shadow", "master", "charlie", "monkey", "senna", "harley", "hunter",
    "joshua", "ginger", "system", "oracle", "secret", "security", "server", "access",
    "password12", "password1", "pass", "letmein", "login", "root", "default", "guest",
    "computer", "keyboard", "qwertyuiop", "asdfghjkl", "zxcvbnm", "abc123", "123abc",
    "qwerty123", "asdf123", "123456a", "123456abc", "aaaaaa", "11111111", "000000",
    "666666", "777777", "888888", "999999", "121212", "123123", "112233", "qwertyui",
    "monkey1", "charlie1", "joshua1", "harley1", "hunter1", "ginger1", "daniel",
    "thomas", "jessica", "charlotte", "hannah", "sophie", "olivia", "emma", "william",
    "oliver", "george", "harry", "jack", "jacob", "noah", "charlie", "muhammad",
    "adidas", "nike", "jordan", "puma", "reebok", "supreme", "gucci", "prada",
    "rolex", "ferrari", "porsche", "mustang", "corvette", "camaro", "tesla",
    "batman", "superman", "spiderman", "ironman", "avengers", "marvel", "starwars",
    "pokemon", "dragon", "matrix", "avatar", "inception", "gladiator", "godfather",
    "microsoft", "apple", "google", "amazon", "facebook", "netflix", "youtube",
    "samsung", "sony", "nintendo", "playstation", "xbox", "windows", "linux", "macos",
    "android", "iphone", "ipad", "macbook", "safari", "chrome", "firefox", "opera",
    "boston", "chicago", "dallas", "denver", "detroit", "houston", "lasvegas",
    "miami", "newyork", "orlando", "phoenix", "seattle", "washington", "london",
    "paris", "berlin", "tokyo", "sydney", "toronto", "montreal", "vancouver"
];

// Export for browser use via global scope or module if needed.
// Since we are using standard browser JS scripts, we can just attach it to window or declare as global.
window.COMMON_PASSWORDS = COMMON_PASSWORDS;
