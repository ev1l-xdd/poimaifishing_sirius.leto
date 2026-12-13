// Функция для переключения экранов
function showScreen(screenId) {
    // 1. Находим все экраны и скрываем их
    const screens = document.querySelectorAll('.screen');
    screens.forEach(screen => {
        screen.classList.remove('active');
    });

    // 2. Находим нужный экран и показываем его
    const activeScreen = document.getElementById(screenId);
    if (activeScreen) {
        activeScreen.classList.add('active');
    }
}

// Логика для кнопки "Verify" на первом экране
const verifyBtn = document.getElementById('verifyBtn');
const urlInput = document.getElementById('urlInput');

verifyBtn.addEventListener('click', () => {
    const url = urlInput.value.trim();
    
    // Если поле пустое - просим ввести
    if (url === "") {
        alert("Пожалуйста, вставьте ссылку!");
        return;
    }

    // Имитация проверки (заглушка). 
    // Если в ссылке есть буква "I" (как в твоем примере), показываем красный экран.
    // В будущем здесь будет запрос к бэкенду: fetch('http://localhost:8000/api/check')
    
    if (url.includes('I') || url.includes('l')) {
        // Подставляем введенную ссылку в красный экран
        document.getElementById('badUrlText').innerText = url;
        showScreen('screen-detector-bad');
    } else {
        // Подставляем введенную ссылку в зеленый экран
        document.getElementById('goodUrlText').innerText = url;
        showScreen('screen-detector-good');
    }
});
