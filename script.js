"use strict";

/*
 * SecurePass – Password Strength Analyzer
 * ----------------------------------------
 * Privacy & Security Guarantees:
 * - All analysis runs strictly in your browser memory.
 * - Passwords are never sent to any server or API.
 * - Passwords are never stored in cookies, localStorage, or sessionStorage.
 * - Passwords are never logged to the browser console.
 */
(() => {
  // Small local list of commonly abused passwords (checked offline only).
  const COMMON_PASSWORDS = new Set([
    "password",
    "password1",
    "passw0rd",
    "qwerty",
    "qwerty123",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "admin",
    "administrator",
    "letmein",
    "welcome",
    "iloveyou",
    "abc123",
    "monkey",
    "dragon",
    "football",
    "sunshine",
    "master",
  ]);

  // Known sequential patterns checked in lowercase (forward and backward).
  const SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
  ];

  // Cache references to the page elements we update.
  const passwordInput = document.getElementById("passwordInput");
  const toggleVisibilityBtn = document.getElementById("toggleVisibilityBtn");
  const eyeIcon = document.getElementById("eyeIcon");
  const eyeOffIcon = document.getElementById("eyeOffIcon");
  const charCount = document.getElementById("charCount");

  const strengthSection = document.getElementById("strengthSection");
  const strengthBadge = document.getElementById("strengthBadge");
  const strengthScore = document.getElementById("strengthScore");
  const strengthSummary = document.getElementById("strengthSummary");
  const meterTrack = document.getElementById("meterTrack");
  const meterSegments = Array.from(document.querySelectorAll(".meter-segment"));

  const lengthCard = document.getElementById("lengthCard");
  const lengthBadge = document.getElementById("lengthBadge");
  const lengthBarFill = document.getElementById("lengthBarFill");
  const lengthHint = document.getElementById("lengthHint");

  const checkElements = {
    uppercase: document.getElementById("checkUpper"),
    lowercase: document.getElementById("checkLower"),
    number: document.getElementById("checkNumber"),
    special: document.getElementById("checkSpecial"),
  };

  const recommendationsList = document.getElementById("recommendationsList");

  /**
   * Checks whether a password contains a sequential run of 4+ characters
   * such as "abcd", "1234", "4321", or "qwer".
   */
  function hasSequentialPattern(password) {
    const lower = password.toLowerCase();
    if (lower.length < 4) return false;

    for (const seq of SEQUENCES) {
      const reversed = seq.split("").reverse().join("");
      for (let i = 0; i <= seq.length - 4; i++) {
        const chunk = seq.slice(i, i + 4);
        const revChunk = reversed.slice(i, i + 4);
        if (lower.includes(chunk) || lower.includes(revChunk)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Checks whether a password matches a very common weak word,
   * even with numbers or symbols added to the edges (e.g., "Password1!").
   */
  function isCommonPassword(password) {
    const lower = password.toLowerCase().trim();
    if (COMMON_PASSWORDS.has(lower)) return true;

    const stripped = lower.replace(/[^a-z]/g, "");
    if (stripped.length >= 5 && COMMON_PASSWORDS.has(stripped)) {
      return true;
    }

    return false;
  }

  /**
   * Inspects the password and returns boolean flags for each rule.
   */
  function analyzeCharacters(password) {
    return {
      length: password.length,
      uppercase: /[A-Z]/.test(password),
      lowercase: /[a-z]/.test(password),
      number: /[0-9]/.test(password),
      special: /[^A-Za-z0-9\s]/.test(password),
      hasRepeatedChars: /(.)\1{2,}/.test(password),
      hasSequence: hasSequentialPattern(password),
      isCommon: password.length > 0 && isCommonPassword(password),
    };
  }

  /**
   * Calculates a 0–100 security score based on length, character variety,
   * and simple pattern penalties.
   */
  function calculateScore(checks) {
    const { length } = checks;
    if (length === 0) return 0;

    // 1. Length points (up to 40 points)
    let lengthPoints = 0;
    if (length <= 5) {
      lengthPoints = length * 2;
    } else if (length <= 7) {
      lengthPoints = 10 + (length - 5) * 3;
    } else if (length <= 11) {
      lengthPoints = 16 + (length - 7) * 3.5;
    } else if (length <= 15) {
      lengthPoints = 30 + (length - 11) * 2;
    } else {
      lengthPoints = 40;
    }

    // 2. Character variety points (up to 60 points)
    let varietyPoints = 0;
    let typesCount = 0;

    if (checks.uppercase) {
      varietyPoints += 12;
      typesCount++;
    }
    if (checks.lowercase) {
      varietyPoints += 12;
      typesCount++;
    }
    if (checks.number) {
      varietyPoints += 12;
      typesCount++;
    }
    if (checks.special) {
      varietyPoints += 14;
      typesCount++;
    }

    if (typesCount === 3) {
      varietyPoints += 5;
    } else if (typesCount === 4) {
      varietyPoints += 10;
    }

    let score = lengthPoints + varietyPoints;

    // 3. Penalties for predictable patterns
    if (checks.isCommon) score -= 25;
    if (checks.hasRepeatedChars) score -= 10;
    if (checks.hasSequence) score -= 10;

    // 4. Length caps prevent short passwords from rating too high
    if (length < 6) {
      score = Math.min(score, 39);
    } else if (length < 8) {
      score = Math.min(score, 59);
    } else if (length < 12) {
      score = Math.min(score, 84);
    }

    return Math.max(0, Math.min(100, Math.round(score)));
  }

  /**
   * Maps a numeric score to one of the four strength levels:
   * Weak, Medium, Strong, or Very Strong.
   */
  function getStrengthInfo(score, hasInput) {
    if (!hasInput) {
      return {
        level: "idle",
        label: "Waiting",
        segments: 0,
        summary: "Enter a password to check its length, character mix, and security strength.",
      };
    }

    if (score < 40) {
      return {
        level: "weak",
        label: "Weak",
        segments: 1,
        summary: "Easy to guess or crack. Follow the recommendations below to improve it.",
      };
    }

    if (score < 65) {
      return {
        level: "medium",
        label: "Medium",
        segments: 2,
        summary: "A reasonable start, but adding more length and variety will make it safer.",
      };
    }

    if (score < 85) {
      return {
        level: "strong",
        label: "Strong",
        segments: 3,
        summary: "Good protection against most attacks. A few tweaks can make it even stronger.",
      };
    }

    return {
      level: "very-strong",
      label: "Very Strong",
      segments: 4,
      summary: "Excellent length and character diversity. Keep this password unique to one account.",
    };
  }

  /**
   * Computes visual state and hint text for the length analysis bar.
   */
  function getLengthInfo(length) {
    if (length === 0) {
      return {
        state: "idle",
        percent: 0,
        badge: "0 / 12+ ideal",
        hint: "Aim for at least 12 characters for stronger protection.",
      };
    }

    const percent = Math.min(100, Math.round((length / 16) * 100));

    if (length < 8) {
      return {
        state: "short",
        percent,
        badge: `${length} chars · Too short`,
        hint: `Add ${8 - length} more character${8 - length === 1 ? "" : "s"} to reach the 8-character minimum.`,
      };
    }

    if (length < 12) {
      return {
        state: "ok",
        percent,
        badge: `${length} chars · Fair`,
        hint: `Meets the minimum length. Add ${12 - length} more for stronger security.`,
      };
    }

    if (length < 16) {
      return {
        state: "good",
        percent,
        badge: `${length} chars · Good`,
        hint: "Solid length. 16+ characters offers even greater resistance.",
      };
    }

    return {
      state: "excellent",
      percent: 100,
      badge: `${length} chars · Excellent`,
      hint: "Strong password length that resists brute-force attacks well.",
    };
  }

  /**
   * Builds a list of clear, actionable security recommendations.
   */
  function buildRecommendations(checks, strengthLevel) {
    if (checks.length === 0) {
      return [
        {
          type: "neutral",
          text: "Start typing above to receive tailored suggestions for strengthening your password.",
        },
      ];
    }

    const tips = [];

    if (checks.isCommon) {
      tips.push({
        type: "warning",
        text: "Avoid common words or well-known passwords, even with numbers or symbols added.",
      });
    }

    if (checks.length < 8) {
      tips.push({
        type: "warning",
        text: "Use at least 8 characters—12 or more is strongly recommended.",
      });
    } else if (checks.length < 12) {
      tips.push({
        type: "tip",
        text: "Lengthen your password to 12+ characters to significantly slow down guessing attacks.",
      });
    }

    if (!checks.uppercase) {
      tips.push({
        type: "tip",
        text: "Add at least one uppercase letter (A–Z).",
      });
    }

    if (!checks.lowercase) {
      tips.push({
        type: "tip",
        text: "Add at least one lowercase letter (a–z).",
      });
    }

    if (!checks.number) {
      tips.push({
        type: "tip",
        text: "Include one or more numbers (0–9).",
      });
    }

    if (!checks.special) {
      tips.push({
        type: "tip",
        text: "Add a special character such as !, @, #, $, %, or &.",
      });
    }

    if (checks.hasRepeatedChars) {
      tips.push({
        type: "warning",
        text: "Avoid repeating the same character three or more times in a row.",
      });
    }

    if (checks.hasSequence) {
      tips.push({
        type: "warning",
        text: "Avoid sequential runs like 1234, abcd, or keyboard rows like qwerty.",
      });
    }

    if (tips.length === 0) {
      tips.push({
        type: "success",
        text: "Great work! All core security checks are met. Never reuse this password across different sites.",
      });
    } else if (strengthLevel === "very-strong") {
      tips.push({
        type: "success",
        text: "Very strong password overall—just make sure it is unique to this account.",
      });
    }

    return tips;
  }

  /**
   * Updates the recommendations list safely using textContent (no innerHTML).
   */
  function renderRecommendations(items) {
    recommendationsList.textContent = "";

    for (const item of items) {
      const li = document.createElement("li");
      li.className = `rec-item rec-${item.type}`;
      li.textContent = item.text;
      recommendationsList.appendChild(li);
    }
  }

  /**
   * Updates each character-detection checklist card.
   */
  function renderChecks(checks) {
    for (const [key, element] of Object.entries(checkElements)) {
      const isMet = Boolean(checks[key]);
      element.dataset.met = String(isMet);
      const statusLabel = element.querySelector(".check-status");
      if (statusLabel) {
        statusLabel.textContent = isMet ? "Detected" : "Missing";
      }
    }
  }

  /**
   * Main update function triggered whenever the user types in the input.
   */
  function analyzeAndRender() {
    const password = passwordInput.value;
    const checks = analyzeCharacters(password);
    const score = calculateScore(checks);
    const strength = getStrengthInfo(score, password.length > 0);
    const lengthInfo = getLengthInfo(checks.length);

    // Character counter
    charCount.textContent = `${checks.length} character${checks.length === 1 ? "" : "s"}`;

    // Strength meter section
    strengthSection.dataset.level = strength.level;
    strengthBadge.textContent = strength.label;
    strengthScore.textContent = `${score} / 100`;
    strengthSummary.textContent = strength.summary;
    meterTrack.setAttribute("aria-valuenow", String(score));

    meterSegments.forEach((segment, index) => {
      segment.classList.toggle("active", index < strength.segments);
    });

    // Length analysis bar
    lengthCard.dataset.state = lengthInfo.state;
    lengthBadge.textContent = lengthInfo.badge;
    lengthBarFill.style.width = `${lengthInfo.percent}%`;
    lengthHint.textContent = lengthInfo.hint;

    // Detection checklist & recommendations
    renderChecks(checks);
    renderRecommendations(buildRecommendations(checks, strength.level));
  }

  /**
   * Toggles the password field between hidden (dots) and visible (plain text).
   */
  function togglePasswordVisibility() {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";

    toggleVisibilityBtn.setAttribute("aria-pressed", String(isHidden));
    toggleVisibilityBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
    toggleVisibilityBtn.title = isHidden ? "Hide password" : "Show password";

    eyeIcon.classList.toggle("hidden", isHidden);
    eyeOffIcon.classList.toggle("hidden", !isHidden);
    passwordInput.focus();
  }

  // Wire up real-time events.
  passwordInput.addEventListener("input", analyzeAndRender);
  toggleVisibilityBtn.addEventListener("click", togglePasswordVisibility);

  // Set initial UI state on page load.
  analyzeAndRender();
})();
