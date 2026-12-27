// Запросы к Python. GET получает данные, POST отправляет JSON.
async function api(path, data) {
    const options = data === undefined ? {} : {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(data)
    };
    const response = await fetch('/api/' + path, options);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Ошибка сервера');
    return result;
}

function el(id) { return document.getElementById(id); }

function add(parent, tag, text, className) {
    const item = document.createElement(tag);
    item.textContent = text;
    if (className) item.className = className;
    parent.append(item);
    return item;
}

function showScreen(id) {
    document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
    el(id).classList.add('active');
    if (id === 'screen-game-theory' && !lessons.length) loadLessons();
    if (id === 'screen-game-practice' && !cards.length) loadPractice();
}

// Детектор ссылок
async function verify() {
    const button = el('verifyBtn');
    button.disabled = true;
    button.textContent = 'Проверяем...';
    el('detectorError').textContent = '';
    try {
        const data = await api('check', {text: el('urlInput').value, external: el('externalCheck').checked});
        const bad = data.result === 'phishing';
        const box = el(bad ? 'badDetails' : 'goodDetails');
        box.replaceChildren();
        data.results.forEach((item, i) => {
            if (i) box.append(document.createElement('hr'));
            add(box, 'p', item.url);
            add(box, 'strong', item.result === 'phishing' ? 'Обнаружены признаки фишинга' : 'Оценка ниже порога опасности');
            const list = add(box, 'ul', '');
            item.reasons.forEach(reason => add(list, 'li', reason));
            add(box, 'p', item.advice);
            const status = item.phishunt_status;
            const ph = item.phishunt;
            if (ph) {
                add(box, 'strong', 'Phishunt.io: ' + ph.verdict_ru);
                const feeds = {
                    google_safe_browsing: 'Google Safe Browsing',
                    openphish: 'OpenPhish',
                    phishtank: 'PhishTank',
                    urlscan: 'URLScan'
                };
                const found = Object.keys(feeds).filter(name => ph.feeds && ph.feeds[name] === true);
                if (found.length) add(box, 'p', 'Совпадения по данным сервиса: ' + found.map(name => feeds[name]).join(', '));
                if (ph.verdict === 'no_evidence' || ph.verdict === 'not_assessed') {
                    add(box, 'p', 'Отсутствие данных не означает, что ссылка безопасна.');
                }
            } else if (status === 'disabled') {
                add(box, 'p', 'Phishunt.io: проверка отключена. Использованы только локальные правила.');
            } else if (status === 'not_supported') {
                add(box, 'p', 'Phishunt.io: нужен полный адрес с http:// или https:// (до 2048 символов). Использованы локальные правила.');
            } else {
                add(box, 'p', 'Phishunt.io: ответ не получен. Использованы только локальные правила.');
            }
        });
        showScreen(bad ? 'screen-detector-bad' : 'screen-detector-good');
    } catch (error) {
        el('detectorError').textContent = error.message;
    } finally {
        button.disabled = false;
        button.textContent = 'Verify';
    }
}
el('verifyBtn').onclick = verify;

// Учебник
let lessons = [];
let currentChapter = 0;
let chapterRequest = 0;
let theoryAnswers = {};

function showTheoryView(view) {
    if (view === 'menu') chapterRequest++;
    el('theory-menu-view').style.display = view === 'menu' ? 'grid' : 'none';
    el('theory-chapter-view').style.display = view === 'menu' ? 'none' : 'block';
}

async function loadLessons() {
    const menu = el('theory-menu-view');
    try {
        const data = await api('theory/lessons');
        lessons = data.lessons;
        menu.replaceChildren();
        lessons.forEach(lesson => {
            const button = add(menu, 'button', '', 'chapter-btn');
            add(button, 'span', lesson.id);
            button.append(document.createTextNode(lesson.title));
            button.onclick = () => openChapter(lesson.id);
        });
    } catch (error) {
        menu.replaceChildren();
        add(menu, 'p', error.message, 'error-text');
        add(menu, 'button', 'Повторить', 'btn-secondary').onclick = loadLessons;
    }
}

async function openChapter(id) {
    const request = ++chapterRequest;
    currentChapter = lessons.findIndex(item => item.id === id);
    if (currentChapter < 0) return;
    showTheoryView('chapter');
    el('chapter-counter').textContent = id;
    el('chapter-title').textContent = 'Загрузка...';
    el('chapter-text').textContent = '';
    el('testColumns').replaceChildren();
    try {
        const lesson = await api('theory/lessons/' + id);
        if (request !== chapterRequest) return;
        el('chapter-title').textContent = 'Глава ' + lesson.id + '. ' + lesson.title;
        el('chapter-text').textContent = lesson.description;
        lesson.questions.forEach(q => showQuestion(lesson, q));
    } catch (error) {
        if (request !== chapterRequest) return;
        el('chapter-title').textContent = error.message;
        add(el('testColumns'), 'button', 'Повторить', 'btn-secondary').onclick = () => openChapter(id);
    }
}

function showQuestion(lesson, q) {
    const box = add(el('testColumns'), 'div', '', 'test-col');
    add(box, 'div', q.question, 'test-question');
    const name = 'q' + q.id;
    const key = lesson.id + ':' + q.id;
    const radios = q.options.map((option, i) => {
        const label = add(box, 'label', '', 'test-option');
        const radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = name;
        radio.value = i;
        label.append(radio, document.createTextNode(option));
        return radio;
    });
    const button = add(box, 'button', 'Проверить ответ', 'btn-secondary');
    const feedback = add(box, 'div', '', 'test-feedback');
    function showAnswer(saved) {
        radios.forEach(r => {
            r.checked = Number(r.value) === saved.answer;
            r.disabled = true;
        });
        button.disabled = true;
        feedback.className = 'test-feedback ' + (saved.data.correct ? 'text-green' : 'text-red');
        feedback.textContent = (saved.data.correct ? 'Верно! ' : 'Неверно. Правильный ответ: ' + q.options[saved.data.right] + '. ') + saved.data.info;
    }
    if (theoryAnswers[key]) showAnswer(theoryAnswers[key]);
    button.onclick = async () => {
        const selected = radios.find(r => r.checked);
        if (!selected) {
            feedback.textContent = 'Выбери вариант ответа.';
            return;
        }
        button.disabled = true;
        radios.forEach(r => r.disabled = true);
        try {
            const answer = Number(selected.value);
            const data = await api('theory/answer', {lesson_id: lesson.id, question_id: q.id, answer});
            theoryAnswers[key] = {answer, data};
            showAnswer(theoryAnswers[key]);
        } catch (error) {
            feedback.textContent = error.message;
            button.disabled = false;
            radios.forEach(r => r.disabled = false);
        }
    };
}

function nextChapter() {
    if (currentChapter < lessons.length - 1) openChapter(lessons[currentChapter + 1].id);
}
function prevChapter() {
    if (currentChapter > 0) openChapter(lessons[currentChapter - 1].id);
}

// Практика. Карточки, правильные ответы и подсчёт баллов приходят с сервера.
let cards = [];
let hintText = '';
let practiceIndex = 0;
let answers = {};
let hints = {};
let busy = false;

async function loadPractice() {
    if (busy) return;
    busy = true;
    el('answerBtn').disabled = true;
    el('hintBtn').disabled = true;
    el('nextPracticeBtn').disabled = true;
    el('prevPracticeBtn').disabled = true;
    el('practiceCard').textContent = 'Загрузка...';
    try {
        const data = await api('game/questions');
        cards = data.questions;
        hintText = data.hint;
        practiceIndex = 0;
        showPractice();
    } catch (error) {
        el('practiceCard').replaceChildren();
        add(el('practiceCard'), 'p', error.message, 'error-text');
        add(el('practiceCard'), 'button', 'Повторить', 'btn-secondary').onclick = loadPractice;
    } finally {
        busy = false;
    }
}

function practiceMessage(text, style) {
    const box = el('practiceResult');
    box.style.display = 'block';
    box.className = 'practice-result ' + style;
    box.textContent = text;
}

function showPractice() {
    const card = cards[practiceIndex];
    if (!card) return;
    el('practiceTitle').textContent = 'Это фишинг?';
    const box = el('practiceCard');
    box.replaceChildren();
    add(box, 'p', 'Тип: ' + card.type);
    add(box, 'p', 'Отправитель: ' + card.sender);
    if (card.title) add(box, 'h3', card.title);
    add(box, 'p', card.description);
    if (card.link) add(box, 'p', 'Ссылка: ' + card.link);
    el('practice-counter').textContent = (practiceIndex + 1) + '/' + cards.length;
    el('practiceResult').style.display = 'none';
    const saved = answers[card.id];
    document.querySelectorAll('input[name="practiceAnswer"]').forEach(r => {
        r.checked = !!saved && r.value === saved.answer;
        r.disabled = !!saved;
    });
    el('answerBtn').disabled = !!saved;
    el('hintBtn').disabled = !!saved || !!hints[card.id];
    el('prevPracticeBtn').disabled = practiceIndex === 0;
    el('nextPracticeBtn').disabled = !saved;
    el('nextPracticeBtn').textContent = practiceIndex === cards.length - 1 ? 'Итоги ›' : '›';
    if (saved) showPracticeAnswer(saved.data);
    else if (hints[card.id]) practiceMessage('Подсказка: ' + hintText, 'hint');
}

function showPracticeAnswer(data) {
    const right = data.right === 'phishing' ? 'Фишинг' : 'Не фишинг';
    practiceMessage((data.correct ? 'Верно! ' : 'Неверно. Правильный ответ: ' + right + '. ') + data.info, data.correct ? 'correct' : 'wrong');
}

async function checkPractice() {
    const card = cards[practiceIndex];
    if (!card || answers[card.id] || busy) return;
    const selected = document.querySelector('input[name="practiceAnswer"]:checked');
    if (!selected) return practiceMessage('Сначала выбери вариант ответа.', 'wrong');
    busy = true;
    el('answerBtn').disabled = true;
    el('hintBtn').disabled = true;
    el('prevPracticeBtn').disabled = true;
    document.querySelectorAll('input[name="practiceAnswer"]').forEach(r => r.disabled = true);
    try {
        const data = await api('game/answer', {question_id: card.id, answer: selected.value});
        answers[card.id] = {answer: selected.value, hint: !!hints[card.id], data};
        showPractice();
    } catch (error) {
        showPractice();
        practiceMessage(error.message, 'wrong');
    } finally {
        busy = false;
    }
}

function showHint() {
    const card = cards[practiceIndex];
    if (!card || busy || answers[card.id] || hints[card.id]) return;
    hints[card.id] = true;
    el('hintBtn').disabled = true;
    practiceMessage('Подсказка: ' + hintText + ' (−3 балла)', 'hint');
}

function prevPractice() {
    if (!busy && practiceIndex > 0) {
        practiceIndex--;
        showPractice();
    }
}

async function nextPractice() {
    if (busy || !cards[practiceIndex] || !answers[cards[practiceIndex].id]) return;
    if (practiceIndex < cards.length - 1) {
        practiceIndex++;
        showPractice();
    } else {
        await gameResult();
    }
}

async function gameResult() {
    busy = true;
    el('nextPracticeBtn').disabled = true;
    el('prevPracticeBtn').disabled = true;
    try {
        const list = cards.map(card => ({
            question_id: card.id,
            answer: answers[card.id].answer,
            hint: answers[card.id].hint
        }));
        const data = await api('game/result', {answers: list});
        const box = el('gameSummary');
        box.replaceChildren();
        add(box, 'h3', data.level);
        add(box, 'p', 'Баллы: ' + data.score);
        add(box, 'p', 'Верные ответы: ' + data.correct + ' из ' + data.total + ' (' + data.percent + '%)');
        add(box, 'h4', 'Ошибки');
        if (!data.mistakes.length) add(box, 'p', 'Ошибок нет!');
        data.mistakes.forEach(m => {
            add(box, 'p', m.sender + ': ' + m.description);
            add(box, 'p', 'Твой ответ: ' + (m.answer === 'phishing' ? 'Фишинг' : 'Не фишинг') + '. Правильный ответ: ' + (m.right === 'phishing' ? 'Фишинг' : 'Не фишинг') + '. ' + m.info);
        });
        if (data.tips.length) {
            add(box, 'h4', 'Советы по твоим ошибкам');
            const tips = add(box, 'ul', '');
            data.tips.forEach(tip => add(tips, 'li', tip));
        }
        add(box, 'h4', 'Общая памятка');
        const memo = add(box, 'ul', '');
        data.memo.forEach(tip => add(memo, 'li', tip));
        showScreen('screen-game-result');
    } catch (error) {
        practiceMessage(error.message, 'wrong');
    } finally {
        busy = false;
        el('nextPracticeBtn').disabled = false;
        el('prevPracticeBtn').disabled = practiceIndex === 0;
    }
}

function restartPractice() {
    answers = {};
    hints = {};
    cards = [];
    practiceIndex = 0;
    showScreen('screen-game-practice');
}
