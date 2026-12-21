(function(){var d=document.querySelector(".navdrop");if(!d)return;var bt=d.querySelector(".dropbtn");
function s(o){d.classList.toggle("open",o);bt.setAttribute("aria-expanded",o?"true":"false");}
bt.addEventListener("click",function(e){e.stopPropagation();s(!d.classList.contains("open"));});
d.addEventListener("keydown",function(e){if(e.key==="Escape"&&d.classList.contains("open")){s(false);bt.focus();e.stopPropagation();}});
document.addEventListener("click",function(e){if(!d.contains(e.target))s(false);});
d.addEventListener("focusout",function(e){if(!d.contains(e.relatedTarget))s(false);});})();
