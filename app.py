from flask import Flask, jsonify, request
from flask_cors import CORS
from theory import LESSONS
from features import FEATURE_NAMES, explain, extract_features, find_urls
from game_data import MEMO, HINTS, TIPS, QUESTIONS

app = Flask(__name__)
app.json.ensure_ascii = False
CORS(app)


# вместо мл пока что
def risk(features):
    signs = dict(zip(FEATURE_NAMES, features))
    score = 0
    rules = {
        "has_ip": 0.5,
        "brand_lookalike": 0.5,
        "has_at": 0.4,
        "has_punycode": 0.4,
        "suspicious_tld": 0.3,
        "is_shortener": 0.2,
        "not_https": 0.15
    }
    for name in rules:
        score += signs[name] * rules[name]
    score += 0.15 * min(signs["suspicious_words"], 3)
    if signs["url_length"] > 75:
        score += 0.1
    if signs["num_hyphens"] >= 3:
        score += 0.1
    return min(score, 1.0)


def error(text, code=400):
    return jsonify({"error": text}), code


def find(items, id):
    for item in items:
        if item["id"] == id:
            return item
    return None

def check_url(url):
    features = extract_features(url)
    score = risk(features)
    reasons = explain(features)
    if score >= 0.5:
        result = "phishing"
        confidence = score
        advice = "Не переходите по ссылке и не вводите данные. Проверьте отправителя через официальный сайт."
        if not reasons:
            reasons = ["Обнаружены признаки фишинга"]
    else:
        result = "safe"
        confidence = 1 - score
        advice = "Явных признаков фишинга нет, но это не гарантирует безопасность сайта"
        if not reasons:
            reasons = ["Явных признаков фишинга не найдено"]
    return {
        "url": url,
        "result": result,
        "confidence": round(confidence, 2),
        "reasons": reasons,
        "advice": advice
    }


@app.post("/api/check")
def check():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Некорректный формат")
    text = data.get("text", "")
    if not isinstance(text, str):
        return error("Поле должно содержать строку")
    text = text.strip()
    if not text:
        return error("Вставьте ссылку или текст для проверки")
    if len(text) > 5000:
        return error("Слишком длинный текст (максимум 5000 символов)")
    urls = find_urls(text)
    if not urls:
        return error("В тексте не найдено ни одной ссылки")
    results = []
    result = "safe"
    try:
        for url in urls[:10]:
            item = check_url(url)
            results.append(item)
            if item["result"] == "phishing":
                result = "phishing"
    except ValueError:
        return error("Некорректный формкт ссылки")
    return jsonify({"result": result, "results": results})


@app.get("/api/game/questions")
def game_questions():
    cards = []
    for card in QUESTIONS:
        cards.append({
            "id": card["id"],
            "type": card["type"],
            "sender": card["sender"],
            "title": card["title"],
            "description": card["description"],
            "link": card["link"]
        })
    return jsonify({"questions": cards, 
                    "hint": HINTS["default"]})


def right_answer(card):
    if card["phishing"]:
        return "phishing"
    return "safe"


@app.post("/api/game/answer")
def game_answer():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Некорректный формат")
    id = data.get("question_id")
    answer = data.get("answer")
    if type(id) is not int:
        return error("Некорректный номер вопроса")
    card = find(QUESTIONS, id)
    if card is None or answer not in ("phishing", "safe"):
        return error("Некорректный вопрос или ответ")
    right = right_answer(card)
    return jsonify({"correct": answer == right, 
                    "right": right, 
                    "info": card["info"]})


def level(percent):
    if percent >= 90:
        return "Эксперт по безопасности"
    if percent >= 70:
        return "Опытный пользователь"
    if percent >= 40:
        return "Любитель"
    return "Новичок"


@app.post("/api/game/result")
def game_result():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Некорректный формат")
    answers = data.get("answers")
    score = 0
    series = 0
    count = 0
    mistakes = []
    tips = []
    used = []
    for item in answers:
        if not isinstance(item, dict):
            return error("Некорректный формат ответв")
        id = item.get("question_id")
        answer = item.get("answer")
        hint = item.get("hint", False)
        if type(id) is not int:
            return error("Некорректный номер вопроса")
        if id in used:
            return error("Нельзя отвечать на один вопрос несколько раз")
        card = find(QUESTIONS, id)
        if card is None or answer not in ("phishing", "safe"):
            return error("Некорректный вопрос или ответ")
        used.append(id)
        right = right_answer(card)
        if answer == right:
            count += 1
            series += 1
            score += 10
            if series >= 3:
                score += 2 * (series - 2)
        else:
            series = 0
            mistakes.append({
                "question_id": id,
                "sender": card["sender"],
                "description": card["description"],
                "answer": answer,
                "right": right,
                "info": card["info"]
            })
            for tag in card["tags"]:
                if tag in TIPS and TIPS[tag] not in tips:
                    tips.append(TIPS[tag])
        if hint:
            score -= 3
    total = len(answers)
    percent = round(100 * count / total)
    return jsonify({
        "score": max(score, 0),
        "correct": count,
        "total": total,
        "percent": percent,
        "level": level(percent),
        "mistakes": mistakes,
        "tips": tips,
        "memo": MEMO
    })


@app.get("/api/theory/lessons")
def theory_lessons():
    lessons = []
    for lesson in LESSONS:
        lessons.append({"id": lesson["id"], "title": lesson["title"]})
    return jsonify({"lessons": lessons})


@app.get("/api/theory/lessons/<int:lesson_id>")
def theory_lesson(lesson_id):
    lesson = find(LESSONS, lesson_id)
    if lesson is None:
        return error("Раздел не найден", 404)
    questions = []
    for question in lesson["questions"]:
        questions.append({
            "id": question["id"],
            "question": question["question"],
            "options": question["options"]
        })
    return jsonify({
        "id": lesson["id"],
        "title": lesson["title"],
        "description": lesson["description"],
        "questions": questions
    })


@app.post("/api/theory/answer")
def theory_answer():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Некорректный формат")
    lesson_id = data.get("lesson_id")
    question_id = data.get("question_id")
    answer = data.get("answer")
    if type(lesson_id) is not int or type(question_id) is not int or type(answer) is not int:
        return error("Некорректные данные ответа")
    lesson = find(LESSONS, lesson_id)
    if lesson is None:
        return error("Раздел не найден", 404)
    question = find(lesson["questions"], question_id)
    if question is None:
        return error("Вопрос не найден", 404)
    if not 0 <= answer < len(question["options"]):
        return error("Некорректный вариант ответа")
    return jsonify({
        "correct": answer == question["correct"],
        "right": question["correct"],
        "info": question["info"]
    })


if __name__ == "__main__":
    app.run(port=5000)
