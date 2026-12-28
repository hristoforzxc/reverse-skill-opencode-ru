# Как установить Reverse Lab

В ZIP один навык с именем `reverse-lab`. Вся его рабочая часть находится в `.opencode/skills/reverse-lab/`. Скрипты используют стандартную библиотеку Python 3.9 или новее. Для объяснения вставленного листинга Python не требуется.

## Первая установка

1. Распакуйте `reverse-skill.zip` в отдельную папку. В ней должны лежать этот файл и скрытый каталог `.opencode`.
2. Откройте распакованную папку в OpenCode. Чтобы использовать навык в существующем проекте, перенесите **только** каталог `reverse-lab` со всем содержимым в `.opencode/skills/` проекта. Сохраните [лицензию MIT](LICENSE) при распространении.
3. Откройте новую сессию в корне проекта. Попросите модель использовать `reverse-lab` и укажите конкретные файлы. Для проверки загрузки можно попросить назвать путь к загруженному `SKILL.md`.

Для установки из терминала Windows выполните в папке с ZIP команду `Expand-Archive -LiteralPath .\reverse-skill.zip -DestinationPath .\reverse-lab-demo`. Перейдите в неё командой `Set-Location .\reverse-lab-demo`. Для повторного запуска выберите свободную папку. В Linux и macOS распакуйте архив командой `unzip reverse-skill.zip -d reverse-lab-demo`, затем выполните `cd reverse-lab-demo`. Если команда `python` отсутствует, используйте `python3`.

```text
.opencode/skills/reverse-lab/
├── SKILL.md
├── .gitattributes
├── scripts/       # reverse.py и соседние модули
├── references/    # инструкции для разных задач
├── examples/      # числовые поля и файлы переменной длины
└── example/       # отчёт и журнал версии
```

## Переход с двух прежних навыков

Если в проекте уже стоят `reverse-skill-router` и `case-review` из этой поставки, сначала сохраните свои правки и кейсы. Чтобы в списке остался один вход, перенесите эти две старые папки за пределы каталогов навыков. Остальные установленные навыки не затрагивайте. В запросах используйте `reverse-lab`. Для прежних автоматизаций путь к совместимому скрипту теперь `.opencode/skills/reverse-lab/scripts/review_case.py`.

Если OpenCode видит другую копию, проверьте корень открытого проекта, совпадение имени каталога с `name` в [SKILL.md](.opencode/skills/reverse-lab/SKILL.md) и разрешения на загрузку навыков. [Документация OpenCode](https://opencode.ai/docs/skills/) описывает пути поиска и настройки. CLI работает независимо от запуска OpenCode.

## Проверка на комплектных примерах

### Восстановление полей и чтение пятой записи

Для первого запуска в PowerShell выберите свободное имя схемы. Оба пути к данным ниже отсчитываются от корня проекта.

```powershell
$lab = '.opencode/skills/reverse-lab'
$cli = "$lab/scripts/reverse.py"
python -I -B -X utf8 $cli infer "$lab/examples/records.json" --schema-out fields.json
if ($LASTEXITCODE -eq 0) { python -I -B -X utf8 $cli decode fields.json "$lab/examples/unseen.bin" }
```

В Linux и macOS тот же опыт можно выполнить так.

```sh
lab=.opencode/skills/reverse-lab
cli="$lab/scripts/reverse.py"
python3 -I -B -X utf8 "$cli" infer "$lab/examples/records.json" --schema-out fields.json &&
python3 -I -B -X utf8 "$cli" decode fields.json "$lab/examples/unseen.bin"
```

Ожидайте `ready`, затем `width = 2560` и `shift = 215`. Повторный экспорт по существующему пути возвращает код 2. Для проверки без записи на диск опустите `--schema-out fields.json` и добавьте `--format json`. Поля будут в `schema`. Входные примеры и схема должны быть в формате [описания выборки](.opencode/skills/reverse-lab/references/layout.md).

### Поиск счётчика без меток

```powershell
$lab = '.opencode/skills/reverse-lab'
$f = "$lab/examples/frames"
python -I -B -X utf8 "$lab/scripts/reverse.py" frames "$f/a.bin" "$f/b.bin" "$f/c.bin" --holdout "$f/d.bin"
```

На контроле получится `verified` и `12 + 4 × 301 = 1216` байт. Если убрать контроль, статус изменится на `candidate`. При `narrowed` измерение уже помогло выбрать один из вариантов. Для повторной проверки нужен новый файл.

### Сравнение и отчёт

```powershell
$lab = '.opencode/skills/reverse-lab'
$cli = "$lab/scripts/reverse.py"
python -I -B -X utf8 $cli diff "$lab/examples/frames/a.bin" "$lab/examples/frames/b.bin"
python -I -B -X utf8 $cli review "$lab/example" --strict --format json
```

У двух файлов с неизвестной структурой будет `bytewise`. Информация о совпадающих байтах доступна в `byte_window`. Для просмотра секций известного формата используйте `inspect` с путём к файлу, например `python -I -B -X utf8 $cli inspect ../reverse-skill.zip`, если сохранили архив рядом с папкой проекта. [Поддерживаемые структуры и пределы разбора](.opencode/skills/reverse-lab/references/analysis.md).

У отчёта ожидайте `PASS`, код 0 и один проверенный источник из одного. В [журнале](.opencode/skills/reverse-lab/example/evidence/startup.txt) есть строка версии. [F-001](.opencode/skills/reverse-lab/example/report/version.md) утверждает, что запущен официальный выпуск. Для такого вывода нужен независимый источник о происхождении файла, поэтому статус остаётся `candidate`.

![Что подтверждает строка журнала](docs/evidence-graph.svg)

## Как читать предупреждения

| Сигнал | Действие |
|---|---|
| `unknown` или `incomplete` | Проверьте полноту файла и [границы поддержки](.opencode/skills/reverse-lab/references/analysis.md). |
| `ambiguous` | Сравните кандидатов и получите пример, где прогнозы расходятся. В `infer` загляните в `next`. |
| `contradicted` | Сверьте ID, ожидаемые и прочитанные байты или размеры. При ошибке подбора старую схему использовать нельзя. |
| `artifact.hash_mismatch` | Сохраните оригинал, сравните файлы, проверьте перевод строк. Не заменяйте эталон автоматически. |
| `finding.independence` | Найдите независимый источник. Копия лога не является вторым измерением. |
| `finding.superseded_evidence` | Проследите исправления до действующих записей. Повторно сверьте смысл вывода. |
| `WARN` | Проверьте `issues` и `coverage`. При `--strict` предупреждения дают `FAIL` с кодом 1. |

![Что делать с заменённым наблюдением](docs/supersession-chain.svg)

[Правила проверки отчёта](.opencode/skills/reverse-lab/references/review.md) описывают дополнительные поля `build`, `claim`, `value` и `origin`. Для сравнения с прежним поведением запустите `review_case.py` с аргументами `DIR --strict --verify-hashes --format json`.

## Проверка патча

Установка навыка уже завершена. Этот раздел нужен только для сверки происхождения [прежнего валидатора](.opencode/skills/reverse-lab/scripts/review_case.py). Вложенный [reverse-skill.patch](reverse-skill.patch) относится к [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill), ревизия `b972ad0e90f26d8f044828f004da22a4a585da12`. Он не устанавливает Reverse Lab.

Из папки с патчем можно проверить его применимость в отдельной чистой копии. Для клонирования понадобится сеть.

```sh
git clone --filter=blob:none --no-checkout https://github.com/zhaoxuya520/reverse-skill.git reverse-skill-upstream
git -C reverse-skill-upstream sparse-checkout set --cone skills/case-review skills/config skills/ops skills/tests
git -C reverse-skill-upstream checkout --detach b972ad0e90f26d8f044828f004da22a4a585da12
git -C reverse-skill-upstream status --short
git -C reverse-skill-upstream apply --check ../reverse-skill.patch
```

Пустой вывод `status --short` и код 0 у `apply --check` подтверждают чистую копию и применимость патча. Для работы с комплектным навыком менять этот клон не требуется.
