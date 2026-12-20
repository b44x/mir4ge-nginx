'use strict';

const search = document.querySelector('#search');
const topics = document.querySelector('#topics');
const contents = document.querySelector('#contents');
const pages = Array.from(document.querySelectorAll('#reader article'));
const links = Array.from(contents.querySelectorAll('a'));
const mobile = window.matchMedia('(max-width:880px)');
const text = pages.map(page => page.textContent.toLowerCase().replace(/\s+/g,' '));

function expand(open) {
  contents.classList.toggle('open', open);
  topics.setAttribute('aria-expanded', String(open));
  topics.textContent = open ? 'Hide topics' : 'Browse topics';
}
function filter() {
  const words = search.value.toLowerCase().trim().split(/\s+/);
  links.forEach((link,i) => {
    link.hidden = !words.every(word => text[i].includes(word));
  });
  contents.querySelectorAll('div').forEach(group => {
    group.hidden = !group.querySelector('a:not([hidden])');
  });
  document.querySelector('#empty').hidden = links.some(link => !link.hidden);
  contents.scrollTop = 0;
}
function showPage() {
  const index = Math.max(0, pages.findIndex(page => '#'+page.id === location.hash));
  pages.forEach((page,i) => {
    page.hidden = i !== index;
    if (i===index) links[i].setAttribute('aria-current', 'page');
    else links[i].removeAttribute('aria-current');
  });
  document.title = links[index].textContent + ' · mir4ge docs';
  for (const [id,i] of [['prev',index-1],['next',index+1]]) {
    const link=document.getElementById(id);
    link.hidden = !links[i];
    if (links[i]) {
      link.href = links[i].hash;
      link.textContent = (id==='prev' ? '← ' : '') + links[i].textContent + (id==='next' ? ' →' : '');
    }
  }
  search.value='';
  filter();
  expand(false);
  if (!mobile.matches) {
    const item=links[index].getBoundingClientRect();
    const box=contents.getBoundingClientRect();
    if(item.bottom>box.bottom)contents.scrollTop=item.top-box.top-box.height/2;
  }
  window.scrollTo(0,0);
}

search.oninput=()=>{filter();expand(true)};
search.onfocus=()=>expand(true);
topics.onclick=()=>expand(!contents.classList.contains('open'));
contents.onclick=event=>{
  if(event.target.matches('a') && event.target.hash===location.hash){
    event.preventDefault();
    showPage();
  }
};
document.addEventListener('keydown',event=>{
  if(event.metaKey || event.ctrlKey || event.altKey)return;
  if(event.key==='/' && event.target!==search){
    event.preventDefault();
    search.focus();
    search.select();
  } else if(event.key==='Escape'){
    search.value='';
    search.blur();
    filter();
    expand(false);
  } else if(event.key==='Enter' && event.target===search){
    const first = links.find(link=>!link.hidden && link.textContent===search.value.trim()) ||
      links.find(link=>!link.hidden);
    if(first){search.blur();first.click()}
  }
});
window.addEventListener('hashchange',showPage);
document.body.classList.add('interactive');
search.parentElement.hidden=false;
document.querySelector('#pager').hidden=false;
showPage();
