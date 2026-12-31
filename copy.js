'use strict';

const labels = document.documentElement.lang === 'ar'
  ? {copy: 'نسخ', all: 'نسخ الكل', done: 'تم النسخ', manual: 'حدّد النص وانسخه يدويًا', line: 'نسخ الأمر'}
  : {copy: 'Copy', all: 'Copy all', done: 'Copied', manual: 'Select the text and copy manually', line: 'Copy command'};

for (const block of document.querySelectorAll('.snippet')) {
  const code = block.querySelector('code');
  const bar = block.querySelector('.snippet-bar');
  const commands = code.querySelectorAll('.command');
  const status = document.createElement('span');
  status.className = 'copy-status';
  status.setAttribute('role', 'status');
  bar.append(status);
  let reset;

  function copyButton(target, label, compact = false) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = compact ? 'copy-line' : 'copy-block';
    button.setAttribute('aria-label', label + ' · ' + bar.firstElementChild.textContent);
    if (compact) button.title = label;
    else button.textContent = label;

    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(target.textContent);
        status.textContent = labels.done;
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        status.textContent = labels.manual;
      }
      clearTimeout(reset);
      reset = setTimeout(() => { status.textContent = ''; }, 3000);
    });
    return button;
  }

  bar.append(copyButton(code, commands.length ? labels.all : labels.copy));
  commands.forEach((command, i) => {
    const button = copyButton(command, labels.line + ' ' + (i + 1), true);
    command.append(button);
  });
}
