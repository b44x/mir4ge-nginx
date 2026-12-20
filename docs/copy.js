'use strict';
document.querySelectorAll('.cmd button').forEach(button=>{
  const code=button.parentElement.querySelector('code');
  button.onclick=async()=>{
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent='Copied';
    } catch {
      const selection=window.getSelection();
      selection.selectAllChildren(code);
      button.textContent='Selected';
    }
    setTimeout(()=>button.textContent='Copy',1800);
  };
});
