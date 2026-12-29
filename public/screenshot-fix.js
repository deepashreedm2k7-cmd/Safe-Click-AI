/* SAFE CLICK-AI: screenshot -> text -> existing message analysis.
   Add at the end of index.html, after your own scripts:
   <script src="https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js"></script>
   <script src="screenshot-fix.js"></script>
*/
(() => {
  let file = null;
  let busy = false;
  let workerPromise = null;

  const buttons = () => [...document.querySelectorAll('button')];
  const findButton = (re) => buttons().find((b) => re.test(b.textContent));

  // The message box nearest to the "Re-analyse Text" button
  function messageBox(button) {
    for (let el = button.parentElement; el; el = el.parentElement) {
      const box = el.querySelector('textarea');
      if (box) return box;
    }
    return null;
  }

  function status(text) {
    let el = document.getElementById('ocrStatus');
    if (!el) {
      el = document.createElement('p');
      el.id = 'ocrStatus';
      el.setAttribute('role', 'status');
      el.style.cssText = 'font-weight:600;margin:12px 0';
      const anchor = findButton(/Analy[sz]e Screenshot/i);
      if (!anchor) return console.log(text);
      anchor.insertAdjacentElement('afterend', el);
    }
    el.textContent = text;
  }

  function getWorker() {
    if (!workerPromise) {
      workerPromise = Tesseract.createWorker('eng+hin+kan').catch((e) => {
        workerPromise = null;
        throw e;
      });
    }
    return workerPromise;
  }

  async function scan() {
    if (busy || !file) return;
    const consent = document.querySelector('input[type="checkbox"]');
    if (consent && !consent.checked) return status('Please tick the consent box first.');
    if (!/^image\/(png|jpe?g)$/.test(file.type) || file.size > 5 * 1024 * 1024) {
      return status('Please choose a JPG or PNG under 5 MB.');
    }

    busy = true;
    const current = file;
    try {
      status('Reading your screenshot… the first time can take longer.');
      const worker = await getWorker();
      const { data } = await worker.recognize(current);
      if (current !== file) return;

      const text = data.text.trim();
      if (text.length < 10) return status('No clear text found. Try a sharper screenshot.');

      const button = findButton(/Re-analy[sz]e/i);
      const box = button && messageBox(button);
      if (!box) return status('Could not find the message box on this page.');

      box.value = text;
      box.dispatchEvent(new Event('input', { bubbles: true }));
      button.disabled = false;
      button.click();
      status('Screenshot read. Check the text and any links, then see the risk result. Do not tap the link meanwhile.');
    } catch (err) {
      console.error(err);
      status('Could not read the screenshot. Check your internet and try again.');
    } finally {
      busy = false;
      if (current !== file) scan(); // a newer image arrived while reading
    }
  }

  function take(f) {
    if (!f || !f.type.startsWith('image/')) return;
    file = f;
    setTimeout(scan, 100); // automatic scan after upload
  }

  document.addEventListener('change', (e) => {
    if (e.target.matches('input[type="file"]')) take(e.target.files[0]);
    else if (e.target.matches('input[type="checkbox"]') && e.target.checked) scan();
  }, true);

  document.addEventListener('drop', (e) => take(e.dataTransfer?.files[0]), true);

  // Replace the old Analyze / Remove behaviour
  document.addEventListener('click', (e) => {
    const button = e.target.closest('button');
    if (!button) return;
    if (/Analy[sz]e Screenshot/i.test(button.textContent)) {
      e.preventDefault();
      e.stopImmediatePropagation();
      if (file) scan();
      else status('Please upload a screenshot first.');
    } else if (/Remove Image|Start Over/i.test(button.textContent)) {
      file = null;
      status('');
    }
  }, true);
})();
